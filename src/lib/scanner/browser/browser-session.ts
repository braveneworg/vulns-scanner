import 'server-only';

import { type Browser, type BrowserContext, chromium, type Page, type Response } from 'playwright-core';

import type { ContentMatch, Observation, RuntimeValue } from '@/lib/scanner/types/Observation';
import type { PageLoad, RobotsFile, ScanBrowser } from '@/lib/scanner/types/PageLoader';

import { describeLoadFailure, type LoadFailure } from './load-failure';

/**
 * The only module that touches the headless browser (ADR 0003). Its job is to
 * turn an address into an Observation. It identifies itself honestly — the
 * default headless user agent is left alone — and never retries a page that
 * did not answer (ADR 0001).
 */

const NAVIGATION_TIMEOUT_MS = 30_000;
const ROBOTS_TIMEOUT_MS = 15_000;
const ROBOTS_MAX_REDIRECTS = 5;
/** RFC 9309 lets a crawler stop reading robots.txt at 500 KiB. */
const ROBOTS_MAX_LENGTH = 512_000;
const META_POLICY_SELECTOR = 'meta[http-equiv="Content-Security-Policy" i]';
const LINK_SELECTOR = 'a[href]';
const SCRIPT_SELECTOR = 'script[src]';
/** Longer than any real version; keeps a hostile page from handing back megabytes. */
const MAX_RUNTIME_VALUE_LENGTH = 64;
const MAX_SCRIPT_LENGTH = 5_000_000;
/**
 * Ordinary script files take a fraction of a second to match. A file written
 * to make one pattern backtrack was measured at over three minutes.
 */
const CONTENT_MATCH_TIMEOUT_MS = 3000;
const NO_RESPONSE: LoadFailure = { kind: 'unreachable', reason: 'The page could not be loaded.' };

export interface BrowserSession extends ScanBrowser {
  close: () => Promise<void>;
}

export interface BrowserSessionOptions {
  /** Expressions to evaluate in every page, from the advisory data's runtime signatures. */
  runtimeExpressions?: string[];
  /** Regular-expression sources to look for inside the script files a page loads. */
  contentPatterns?: string[];
}

/** What the browser saw of a page, before the session adds what it knows about the certificate. */
type PageRecord = Omit<Observation, 'certificateProblem' | 'httpsUnavailable'>;

type PatternHit = Omit<ContentMatch, 'scriptAddress'>;

/** What looking inside one script file found, or null when it could not be looked inside. */
type ScriptExamination = PatternHit[] | null;

interface DistrustedCertificate {
  /** The origin whose certificate the browser rejected. */
  origin: string;
  problem: string;
}

interface RecordOptions {
  context: BrowserContext;
  address: string;
  runtimeExpressions: string[];
  contentPatterns: string[];
  /** Script files already looked inside during this scan, by address. */
  examinedScripts: Map<string, ScriptExamination>;
}

/**
 * One context for the whole scan, so cookies carry from page to page as they
 * would for a visitor. No downloads, no service workers.
 */
const openContext = (browser: Browser, ignoreHTTPSErrors: boolean): Promise<BrowserContext> =>
  browser.newContext({ ignoreHTTPSErrors, acceptDownloads: false, serviceWorkers: 'block' });

/**
 * Asks the running page to evaluate each expression, so a library can report
 * its own version. The expressions come from the advisory data, never from the
 * Target, and they run inside the page's own sandbox: reading a value sends no
 * request. Each is wrapped and evaluated on its own, so one that throws, or is
 * not valid JavaScript, answers nothing and spoils nothing else.
 */
const askPage = async (page: Page, expressions: string[]): Promise<RuntimeValue[]> => {
  const answers = await Promise.all(
    expressions.map((expression) =>
      page.evaluate<unknown>(`(() => { try { return (${expression}); } catch { return null; } })()`).catch(() => null)
    )
  );

  return expressions.flatMap((expression, index) => {
    const answer = answers.at(index);

    return typeof answer === 'string' ? [{ expression, value: answer.slice(0, MAX_RUNTIME_VALUE_LENGTH) }] : [];
  });
};

/**
 * Runs inside a browser page, not in this process, so it must stand alone: no
 * imports, no outer variables. A pattern that does not compile is skipped.
 */
const findPatterns = ({ text, patterns }: { text: string; patterns: string[] }): PatternHit[] =>
  patterns.flatMap((pattern) => {
    try {
      const version = new RegExp(pattern).exec(text)?.[1];

      return version === undefined ? [] : [{ pattern, version: version.slice(0, 64) }];
    } catch {
      return [];
    }
  });

/**
 * Matches third-party patterns against script text the Target controls,
 * inside a blank page of the browser. Doing it there, and not in this
 * process, is the point: a match that runs away is abandoned by closing the
 * page, and the app — Cancel included — never stops responding.
 */
const matchInSandbox = async (
  context: BrowserContext,
  text: string,
  patterns: string[]
): Promise<ScriptExamination> => {
  const sandbox = await context.newPage();
  const timeLimit = Promise.withResolvers<null>();
  const timer = setTimeout(() => {
    timeLimit.resolve(null);
  }, CONTENT_MATCH_TIMEOUT_MS);

  try {
    return await Promise.race([
      sandbox.evaluate(findPatterns, { text, patterns }).catch(() => null),
      timeLimit.promise,
    ]);
  } finally {
    clearTimeout(timer);
    await sandbox.close();
  }
};

const examineScript = async (
  response: Response,
  { context, contentPatterns }: RecordOptions
): Promise<ScriptExamination> => {
  // The body may be gone (a redirect, an evicted cache entry); that is a script not examined, not a failed scan.
  const text = await response.text().catch(() => null);

  return text === null || text.length > MAX_SCRIPT_LENGTH ? null : matchInSandbox(context, text, contentPatterns);
};

/** Looks inside each script file the page loaded, once per scan, one at a time. */
const examineScripts = async (
  responses: Response[],
  options: RecordOptions
): Promise<Pick<Observation, 'contentMatches' | 'unexaminedScripts'>> => {
  const contentMatches: ContentMatch[] = [];
  const unexaminedScripts: string[] = [];

  for (const response of responses) {
    const scriptAddress = response.url();
    const examination = options.examinedScripts.has(scriptAddress)
      ? (options.examinedScripts.get(scriptAddress) ?? null)
      : await examineScript(response, options);

    options.examinedScripts.set(scriptAddress, examination);

    if (examination === null) {
      unexaminedScripts.push(scriptAddress);
    } else {
      contentMatches.push(...examination.map((hit) => ({ ...hit, scriptAddress })));
    }
  }

  return { contentMatches, unexaminedScripts };
};

/** Collects the script files a page loads, but only when there is something to look for in them. */
const watchScripts = (page: Page, contentPatterns: string[]): Response[] => {
  const scriptResponses: Response[] = [];

  if (contentPatterns.length > 0) {
    page.on('response', (response) => {
      if (response.request().resourceType() === 'script') {
        scriptResponses.push(response);
      }
    });
  }

  return scriptResponses;
};

const recordPage = async (options: RecordOptions): Promise<PageRecord | LoadFailure> => {
  const { context, address, runtimeExpressions, contentPatterns } = options;
  const page = await context.newPage();

  try {
    const scriptResponses = watchScripts(page, contentPatterns);
    const response = await page.goto(address, { waitUntil: 'load', timeout: NAVIGATION_TIMEOUT_MS });

    if (response === null) {
      return NO_RESPONSE;
    }

    const metaTags = await page.locator(META_POLICY_SELECTOR).all();
    const metaContents = await Promise.all(metaTags.map((metaTag) => metaTag.getAttribute('content')));
    // `href` and `src` read as properties are the addresses the browser resolved, not the text of the attributes.
    const links = await page
      .locator(LINK_SELECTOR)
      .evaluateAll((anchors) => anchors.map((anchor) => (anchor as HTMLAnchorElement).href));
    const scriptAddresses = await page
      .locator(SCRIPT_SELECTOR)
      .evaluateAll((scripts) => scripts.map((script) => (script as HTMLScriptElement).src));

    return {
      pageAddress: response.url(),
      statusCode: response.status(),
      responseHeaders: await response.headersArray(),
      metaContentSecurityPolicies: metaContents.filter((content) => content !== null),
      links,
      scriptAddresses,
      runtimeValues: await askPage(page, runtimeExpressions),
      ...(await examineScripts(scriptResponses, options)),
    };
  } catch (error) {
    return describeLoadFailure(error);
  } finally {
    await page.close();
  }
};

const isFailure = (record: PageRecord | LoadFailure): record is LoadFailure => 'kind' in record;

const readRobots = async (context: BrowserContext, target: string): Promise<RobotsFile> => {
  try {
    const response = await context.request.get(`${target}/robots.txt`, {
      failOnStatusCode: false,
      maxRedirects: ROBOTS_MAX_REDIRECTS,
      timeout: ROBOTS_TIMEOUT_MS,
    });
    const status = response.status();

    if (status >= 200 && status < 300) {
      const text = await response.text();

      return { status: 'found', text: text.slice(0, ROBOTS_MAX_LENGTH) };
    }

    // A client error means there is no robots.txt to obey. Anything else means it could not be read.
    return status >= 400 && status < 500 ? { status: 'missing' } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
};

/** Launches the headless browser. The caller must `close()` the session when the scan ends. */
export const openBrowserSession = async ({
  runtimeExpressions = [],
  contentPatterns = [],
}: BrowserSessionOptions = {}): Promise<BrowserSession> => {
  const browser = await chromium.launch({ headless: true });
  const examinedScripts = new Map<string, ScriptExamination>();
  let context = await openContext(browser, false);
  let distrusted: DistrustedCertificate | null = null;

  const record = (address: string): Promise<PageRecord | LoadFailure> =>
    recordPage({ context, address, runtimeExpressions, contentPatterns, examinedScripts });

  const toLoad = (pageRecord: PageRecord): PageLoad => {
    const certificateProblem =
      distrusted !== null && new URL(pageRecord.pageAddress).origin === distrusted.origin ? distrusted.problem : null;

    return { kind: 'loaded', observation: { ...pageRecord, certificateProblem, httpsUnavailable: false } };
  };

  /**
   * The scan continues past a certificate problem and reports it as a Finding.
   * The first attempt failed in the TLS handshake, before any request was
   * sent, so loading again is not a retry of a refused request.
   */
  const loadPastCertificate = async (address: string, problem: string): Promise<PageLoad> => {
    await context.close();
    context = await openContext(browser, true);

    const pageRecord = await record(address);

    if (isFailure(pageRecord)) {
      return {
        kind: 'unreachable',
        reason: pageRecord.kind === 'certificate' ? pageRecord.problem : pageRecord.reason,
      };
    }

    // Redirects may have led elsewhere; the certificate that failed belongs to where the page ended up.
    distrusted = { origin: new URL(pageRecord.pageAddress).origin, problem };

    return toLoad(pageRecord);
  };

  return {
    loadPage: async (address) => {
      const pageRecord = await record(address);

      if (!isFailure(pageRecord)) {
        return toLoad(pageRecord);
      }

      return pageRecord.kind === 'certificate' ? loadPastCertificate(address, pageRecord.problem) : pageRecord;
    },
    readRobotsFile: (target) => readRobots(context, target),
    close: () => browser.close(),
  };
};
