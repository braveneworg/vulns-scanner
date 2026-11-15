import 'server-only';

import type { BrowserContext, Response } from 'playwright-core';

import type { ContentMatch, Observation, SecretSighting } from '@/lib/scanner/types/Observation';

/**
 * Looking inside the script files a page loads: for libraries bundled into
 * them, for secrets, and for a pointer to a source map. The text is controlled
 * by the Target and some of the patterns are third-party, so all of it runs in
 * a blank page of the browser, never in this process (ADR 0003).
 */

const MAX_SCRIPT_LENGTH = 5_000_000;
/**
 * Ordinary script files take a fraction of a second to match. A file written
 * to make one pattern backtrack was measured at over three minutes.
 */
const MATCH_TIMEOUT_MS = 3000;

/** A kind of secret and the regular-expression source that recognises it. */
export interface SecretPattern {
  kind: string;
  source: string;
}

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
const inspectInSandbox = async (text: string, { context, contentPatterns, secretPatterns }: ExamineOptions) => {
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
export const examineScripts = async (responses: Response[], options: ExamineOptions): Promise<ScriptObservations> => {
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
