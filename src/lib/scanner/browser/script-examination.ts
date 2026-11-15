import 'server-only';

import type { BrowserContext, Page, Response } from 'playwright-core';

import type { ContentMatch } from '@/lib/scanner/types/ContentMatch';
import type { Observation } from '@/lib/scanner/types/Observation';
import type { SecretPattern } from '@/lib/scanner/types/SecretPattern';
import type { SecretSighting } from '@/lib/scanner/types/SecretSighting';

/**
 * Looking inside the script files a page loads: for libraries bundled into
 * them, for secrets, and for a pointer to a source map. Scripts written into
 * the page itself are looked inside too, for secrets only. The text is controlled
 * by the Target and some of the patterns are third-party, so all of it runs in
 * a blank page of the browser, never in this process (ADR 0003).
 */

const MAX_SCRIPT_LENGTH = 5_000_000;
/**
 * Ordinary script files take a fraction of a second to match. A file written
 * to make one pattern backtrack was measured at over three minutes.
 */
const MATCH_TIMEOUT_MS = 3000;

const INLINE_SCRIPT_SELECTOR = 'script:not([src])';

export interface ScriptPatterns {
  /** Sources that capture a library's version from recognisable text in its code. */
  contentPatterns: string[];
  secretPatterns: SecretPattern[];
}

interface ScriptFindings {
  hits: Omit<ContentMatch, 'scriptAddress'>[];
  secrets: Omit<SecretSighting, 'scriptAddress'>[];
  pointsToSourceMap: boolean;
}

/** What looking inside one script file found, or null when it could not be looked inside. */
export type ScriptExamination = ScriptFindings | null;

export interface ExamineOptions extends ScriptPatterns {
  context: BrowserContext;
  /** Script files already looked inside during this scan, by address. */
  examinedScripts: Map<string, ScriptExamination>;
}

type ScriptObservations = Pick<
  Observation,
  'contentMatches' | 'unexaminedScripts' | 'secretSightings' | 'sourceMapScripts'
>;

/**
 * Runs inside a browser page, not in this process, so it must stand alone: no
 * imports, no outer variables. A pattern that does not compile is skipped. A
 * secret is masked here, so the secret itself never leaves the browser.
 */
const inspectScript = ({
  text,
  contentPatterns,
  secretPatterns,
}: ScriptPatterns & { text: string }): ScriptFindings => {
  const firstMatch = (source: string): RegExpExecArray | null => {
    try {
      return new RegExp(source).exec(text);
    } catch {
      return null;
    }
  };

  return {
    hits: contentPatterns.flatMap((pattern) => {
      const version = firstMatch(pattern)?.[1];

      return version === undefined ? [] : [{ pattern, version: version.slice(0, 64) }];
    }),
    secrets: secretPatterns.flatMap(({ kind, source }) => {
      const secret = firstMatch(source)?.[0];

      return secret === undefined ? [] : [{ kind, masked: `${secret.slice(0, 4)}…` }];
    }),
    // Only a comment at the very end of the file is the pointer build tools write.
    pointsToSourceMap: /\/\/[#@] sourceMappingURL=\S+\s*$/.test(text.slice(-2000)),
  };
};

/**
 * Doing the matching in a blank page is the point: a match that runs away is
 * abandoned by closing the page, and the app — Cancel included — never stops
 * responding.
 */
const inspectInSandbox = async (
  text: string,
  { context, contentPatterns, secretPatterns }: ExamineOptions
): Promise<ScriptExamination> => {
  const sandbox = await context.newPage();
  const timeLimit = Promise.withResolvers<null>();
  const timer = setTimeout(() => {
    timeLimit.resolve(null);
  }, MATCH_TIMEOUT_MS);

  try {
    return await Promise.race([
      sandbox.evaluate(inspectScript, { text, contentPatterns, secretPatterns }).catch(() => null),
      timeLimit.promise,
    ]);
  } finally {
    clearTimeout(timer);
    await sandbox.close();
  }
};

const examineScript = async (response: Response, options: ExamineOptions): Promise<ScriptExamination> => {
  // The body may be gone (a redirect, an evicted cache entry); that is a script not examined, not a failed scan.
  const text = await response.text().catch(() => null);

  return text === null || text.length > MAX_SCRIPT_LENGTH ? null : inspectInSandbox(text, options);
};

/** True when there is anything to look for, so script bodies are worth reading at all. */
export const hasScriptPatterns = ({ contentPatterns, secretPatterns }: ScriptPatterns): boolean =>
  contentPatterns.length > 0 || secretPatterns.length > 0;

/** Looks inside each script file the page loaded, once per scan, one at a time. */
const examineScriptFiles = async (responses: Response[], options: ExamineOptions): Promise<ScriptObservations> => {
  const observed: ScriptObservations = {
    contentMatches: [],
    unexaminedScripts: [],
    secretSightings: [],
    sourceMapScripts: [],
  };

  for (const response of responses) {
    const scriptAddress = response.url();
    const examination = options.examinedScripts.has(scriptAddress)
      ? (options.examinedScripts.get(scriptAddress) ?? null)
      : await examineScript(response, options);

    options.examinedScripts.set(scriptAddress, examination);

    if (examination === null) {
      observed.unexaminedScripts.push(scriptAddress);
    } else {
      observed.contentMatches.push(...examination.hits.map((hit) => ({ ...hit, scriptAddress })));
      observed.secretSightings.push(...examination.secrets.map((secret) => ({ ...secret, scriptAddress })));
      observed.sourceMapScripts.push(...(examination.pointsToSourceMap ? [scriptAddress] : []));
    }
  }

  return observed;
};

type InlineObservations = Pick<ScriptObservations, 'secretSightings' | 'unexaminedScripts'>;

const NOTHING_INLINE: InlineObservations = { secretSightings: [], unexaminedScripts: [] };

/**
 * Looks for secrets in the scripts written into the page itself, all at once.
 * A secret sighted here has no script address. When the text is too large or
 * too slow to look inside, the page's own address is listed as unexamined.
 */
const examineInlineScripts = async (
  page: Page,
  pageAddress: string,
  options: ExamineOptions
): Promise<InlineObservations> => {
  if (options.secretPatterns.length === 0) {
    return NOTHING_INLINE;
  }

  const texts = await page
    .locator(INLINE_SCRIPT_SELECTOR)
    .evaluateAll((scripts) => scripts.map((script) => script.textContent ?? ''));
  const text = texts.join('\n');

  if (text.trim() === '') {
    return NOTHING_INLINE;
  }

  // Library patterns are for script files: an inline script has no address to report a match by.
  const examination =
    text.length > MAX_SCRIPT_LENGTH ? null : await inspectInSandbox(text, { ...options, contentPatterns: [] });

  return examination === null
    ? { secretSightings: [], unexaminedScripts: [pageAddress] }
    : {
        secretSightings: examination.secrets.map((secret) => ({ ...secret, scriptAddress: null })),
        unexaminedScripts: [],
      };
};

export interface PageScripts {
  page: Page;
  /** The page's address after redirects. */
  pageAddress: string;
  /** The script files the page loaded. */
  responses: Response[];
}

/** Looks inside the script files a page loaded and the scripts written into the page itself. */
export const examineScripts = async (
  { page, pageAddress, responses }: PageScripts,
  options: ExamineOptions
): Promise<ScriptObservations> => {
  const fromFiles = await examineScriptFiles(responses, options);
  const fromPage = await examineInlineScripts(page, pageAddress, options);

  return {
    ...fromFiles,
    secretSightings: [...fromFiles.secretSightings, ...fromPage.secretSightings],
    unexaminedScripts: [...fromFiles.unexaminedScripts, ...fromPage.unexaminedScripts],
  };
};
