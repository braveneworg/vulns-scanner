/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import type { BrowserContext, Page, Response } from 'playwright-core';

import type { Observation } from '@/lib/scanner/types/Observation';

import { readUnseenSource } from './page-source';
import { inspectScript, type ScriptFindings, type ScriptPatterns } from './script-inspection';

/**
 * Looking inside the script files a page loads: for libraries bundled into
 * them, for secrets, for unsafe code, and for a pointer to a source map. The
 * page's own HTML is looked inside too, for secrets and unsafe code only: its
 * inline scripts, comments and attributes, but not the text a visitor reads.
 * The text is controlled by the Target and some of the patterns are
 * third-party, so all of the matching runs in a blank page of the browser,
 * never in this process, where one match that ran away would freeze the app.
 */

const MAX_SCRIPT_LENGTH = 5_000_000;
/**
 * Ordinary script files take a fraction of a second to match. A file written
 * to make one pattern backtrack was measured at over three minutes.
 */
const MATCH_TIMEOUT_MS = 3000;

/** What looking inside one script file found, or null when it could not be looked inside. */
export type ScriptExamination = ScriptFindings | null;

export interface ExamineOptions extends ScriptPatterns {
  context: BrowserContext;
  /** Script files already looked inside during this scan, by address. */
  examinedScripts: Map<string, ScriptExamination>;
}

type ScriptObservations = Pick<
  Observation,
  'contentMatches' | 'unexaminedScripts' | 'secretSightings' | 'codeSightings' | 'sourceMapScripts'
>;

/**
 * Doing the matching in a blank page is the point: a match that runs away is
 * abandoned by closing the page, and the app — Cancel included — never stops
 * responding.
 */
const inspectInSandbox = async (
  text: string,
  { context, contentPatterns, secretPatterns, codePatterns }: ExamineOptions
): Promise<ScriptExamination> => {
  const sandbox = await context.newPage();
  const timeLimit = Promise.withResolvers<null>();
  const timer = setTimeout(() => {
    timeLimit.resolve(null);
  }, MATCH_TIMEOUT_MS);

  try {
    return await Promise.race([
      sandbox.evaluate(inspectScript, { text, contentPatterns, secretPatterns, codePatterns }).catch(() => null),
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
export const hasScriptPatterns = ({ contentPatterns, secretPatterns, codePatterns }: ScriptPatterns): boolean =>
  contentPatterns.length > 0 || secretPatterns.length > 0 || codePatterns.length > 0;

/** Looks inside each script file the page loaded, once per scan, one at a time. */
const examineScriptFiles = async (responses: Response[], options: ExamineOptions): Promise<ScriptObservations> => {
  const observed: ScriptObservations = {
    contentMatches: [],
    unexaminedScripts: [],
    secretSightings: [],
    codeSightings: [],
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
      observed.codeSightings.push(...examination.code.map((code) => ({ ...code, scriptAddress })));
      observed.sourceMapScripts.push(...(examination.pointsToSourceMap ? [scriptAddress] : []));
    }
  }

  return observed;
};

type PageSourceObservations = Pick<ScriptObservations, 'secretSightings' | 'codeSightings' | 'unexaminedScripts'>;

const NOTHING_IN_PAGE: PageSourceObservations = { secretSightings: [], codeSightings: [], unexaminedScripts: [] };

/**
 * Looks for secrets and unsafe code in the page's own HTML: its inline
 * scripts, comments and attributes, all at once. What is sighted here has no
 * script address. When the HTML is too large, cannot be read, or is too slow
 * to look inside, the page's own address is listed as unexamined.
 */
const examinePageSource = async (
  page: Page,
  pageAddress: string,
  options: ExamineOptions
): Promise<PageSourceObservations> => {
  if (options.secretPatterns.length === 0 && options.codePatterns.length === 0) {
    return NOTHING_IN_PAGE;
  }

  // A page that has gone away mid-scan is a page not examined, not a failed scan.
  const source = await page.evaluate(readUnseenSource, MAX_SCRIPT_LENGTH).catch(() => null);
  // Library patterns are for script files: the page's own HTML has no script address to report a match by.
  const examination = source === null ? null : await inspectInSandbox(source, { ...options, contentPatterns: [] });

  return examination === null
    ? { ...NOTHING_IN_PAGE, unexaminedScripts: [pageAddress] }
    : {
        secretSightings: examination.secrets.map((secret) => ({ ...secret, scriptAddress: null })),
        codeSightings: examination.code.map((code) => ({ ...code, scriptAddress: null })),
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

/** Looks inside the script files a page loaded and the page's own HTML. */
export const examineScripts = async (
  { page, pageAddress, responses }: PageScripts,
  options: ExamineOptions
): Promise<ScriptObservations> => {
  const fromFiles = await examineScriptFiles(responses, options);
  const fromPage = await examinePageSource(page, pageAddress, options);

  return {
    ...fromFiles,
    secretSightings: [...fromFiles.secretSightings, ...fromPage.secretSightings],
    codeSightings: [...fromFiles.codeSightings, ...fromPage.codeSightings],
    unexaminedScripts: [...fromFiles.unexaminedScripts, ...fromPage.unexaminedScripts],
  };
};
