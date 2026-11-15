import 'server-only';

import { type Browser, type BrowserContext, chromium, type Page, type Response } from 'playwright-core';

import { isClientErrorStatus, isRedirectStatus, isSuccessStatus } from '@/lib/http-status';
import type { Observation, PlainHttpBehaviour, RuntimeValue } from '@/lib/scanner/types/Observation';
import type { PageLoad, RobotsFile, ScanBrowser } from '@/lib/scanner/types/PageLoader';

import { describeLoadFailure, type LoadFailure } from './load-failure';
import {
  examineScripts,
  hasScriptPatterns,
  type ScriptExamination,
  type ScriptPatterns,
  type SecretPattern,
} from './script-examination';

/**
 * The only module that touches the headless browser (ADR 0003). Its job is to
 * turn an address into an Observation. It identifies itself honestly — the
 * default headless user agent is left alone — and never retries a page that
 * did not answer (ADR 0001).
 */

const NAVIGATION_TIMEOUT_MS = 30_000;
/** For the two requests made outside a page: robots.txt and the plain-HTTP question. */
const REQUEST_TIMEOUT_MS = 15_000;
const ROBOTS_MAX_REDIRECTS = 5;
/** RFC 9309 lets a crawler stop reading robots.txt at 500 KiB. */
const ROBOTS_MAX_LENGTH = 512_000;
const META_POLICY_SELECTOR = 'meta[http-equiv="Content-Security-Policy" i]';
const LINK_SELECTOR = 'a[href]';
const SCRIPT_SELECTOR = 'script[src]';
const SCRIPT_WITHOUT_INTEGRITY_SELECTOR = 'script[src]:not([integrity])';
const FORM_SELECTOR = 'form';
const PASSWORD_SELECTOR = 'input[type="password" i]';
/** Longer than any real version; keeps a hostile page from handing back megabytes. */
const MAX_RUNTIME_VALUE_LENGTH = 64;
const MAX_VISIBLE_TEXT_LENGTH = 100_000;
const VISIBLE_TEXT_TIMEOUT_MS = 2000;
const NO_RESPONSE: LoadFailure = { kind: 'unreachable', reason: 'The page could not be loaded.' };

export interface BrowserSession extends ScanBrowser {
  close: () => Promise<void>;
}

export interface BrowserSessionOptions {
  /** Expressions to evaluate in every page, from the advisory data's runtime signatures. */
  runtimeExpressions?: string[];
  /** Regular-expression sources to look for inside the script files a page loads. */
  contentPatterns?: string[];
  /** Kinds of secret to look for inside those script files. */
  secretPatterns?: SecretPattern[];
}

/** What the browser saw of a page, before the session adds what it knows about the certificate. */
type PageRecord = Omit<Observation, 'certificateProblem' | 'httpsUnavailable'>;

interface DistrustedCertificate {
  /** The origin whose certificate the browser rejected. */
  origin: string;
  problem: string;
}

interface RecordOptions extends ScriptPatterns {
  context: BrowserContext;
  address: string;
  runtimeExpressions: string[];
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

/** Collects the script files a page loads, but only when there is something to look for in them. */
const watchScripts = (page: Page, patterns: ScriptPatterns): Response[] => {
  const scriptResponses: Response[] = [];

  if (hasScriptPatterns(patterns)) {
    page.on('response', (response) => {
      if (response.request().resourceType() === 'script') {
        scriptResponses.push(response);
      }
    });
  }

  return scriptResponses;
};

type PageMarkup = Pick<
  Observation,
  | 'metaContentSecurityPolicies'
  | 'links'
  | 'scriptAddresses'
  | 'scriptsLackingIntegrity'
  | 'formActions'
  | 'hasPasswordField'
  | 'visibleText'
>;

/**
 * Reads what the Checks need from the loaded page. `href`, `src` and `action`
 * read as properties are the addresses the browser resolved, not the text of
 * the attributes.
 */
const readMarkup = async (page: Page): Promise<PageMarkup> => {
  const metaTags = await page.locator(META_POLICY_SELECTOR).all();
  const metaContents = await Promise.all(metaTags.map((metaTag) => metaTag.getAttribute('content')));
  const sources = (scripts: (SVGElement | HTMLElement)[]): string[] =>
    scripts.map((script) => (script as HTMLScriptElement).src);
  // A page with no body, or one still rewriting itself, simply has no text to read.
  const visibleText = await page
    .locator('body')
    .innerText({ timeout: VISIBLE_TEXT_TIMEOUT_MS })
    .catch(() => '');

  return {
    metaContentSecurityPolicies: metaContents.filter((content) => content !== null),
    links: await page
      .locator(LINK_SELECTOR)
      .evaluateAll((anchors) => anchors.map((anchor) => (anchor as HTMLAnchorElement).href)),
    scriptAddresses: await page.locator(SCRIPT_SELECTOR).evaluateAll(sources),
    scriptsLackingIntegrity: await page.locator(SCRIPT_WITHOUT_INTEGRITY_SELECTOR).evaluateAll(sources),
    formActions: await page
      .locator(FORM_SELECTOR)
      .evaluateAll((forms) => forms.map((form) => (form as HTMLFormElement).action)),
    hasPasswordField: (await page.locator(PASSWORD_SELECTOR).count()) > 0,
    visibleText: visibleText.slice(0, MAX_VISIBLE_TEXT_LENGTH),
  };
};

const recordPage = async (options: RecordOptions): Promise<PageRecord | LoadFailure> => {
  const { context, address, runtimeExpressions } = options;
  const page = await context.newPage();

  try {
    const scriptResponses = watchScripts(page, options);
    const response = await page.goto(address, { waitUntil: 'load', timeout: NAVIGATION_TIMEOUT_MS });

    if (response === null) {
      return NO_RESPONSE;
    }

    return {
      pageAddress: response.url(),
      statusCode: response.status(),
      responseHeaders: await response.headersArray(),
      ...(await readMarkup(page)),
      runtimeValues: await askPage(page, runtimeExpressions),
      ...(await examineScripts(scriptResponses, options)),
      // The scan asks this once, for the entry page; see `checkPlainHttp`.
      plainHttp: 'not-checked',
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
      timeout: REQUEST_TIMEOUT_MS,
    });
    const status = response.status();

    if (isSuccessStatus(status)) {
      const text = await response.text();

      return { status: 'found', text: text.slice(0, ROBOTS_MAX_LENGTH) };
    }

    // A client error means there is no robots.txt to obey. Anything else means it could not be read.
    return isClientErrorStatus(status) ? { status: 'missing' } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
};

/**
 * Asks for the Target's front page over plain HTTP, as a visitor who typed the
 * address without `https://` would, and reports whether the Target sends them
 * on to HTTPS. Redirects are not followed: the first answer is the answer.
 *
 * A Target that is itself a plain-HTTP origin has already answered: the scan
 * loaded its entry page over HTTP and was not sent on to HTTPS.
 */
const askOverPlainHttp = async (context: BrowserContext, target: string): Promise<PlainHttpBehaviour> => {
  const { protocol, hostname } = new URL(target);

  if (protocol !== 'https:') {
    return 'served-over-http';
  }

  try {
    const response = await context.request.get(`http://${hostname}/`, {
      failOnStatusCode: false,
      maxRedirects: 0,
      timeout: REQUEST_TIMEOUT_MS,
    });
    const status = response.status();
    const location = response.headers().location ?? '';

    if (isRedirectStatus(status)) {
      return location.toLowerCase().startsWith('https:') ? 'redirects-to-https' : 'served-over-http';
    }

    return isSuccessStatus(status) ? 'served-over-http' : 'unknown';
  } catch {
    // Nothing listening on port 80 is not a Weakness; it is simply not known.
    return 'unknown';
  }
};

/** Launches the headless browser. The caller must `close()` the session when the scan ends. */
export const openBrowserSession = async ({
  runtimeExpressions = [],
  contentPatterns = [],
  secretPatterns = [],
}: BrowserSessionOptions = {}): Promise<BrowserSession> => {
  const browser = await chromium.launch({ headless: true });
  const examinedScripts = new Map<string, ScriptExamination>();
  let context = await openContext(browser, false);
  let distrusted: DistrustedCertificate | null = null;

  const record = (address: string): Promise<PageRecord | LoadFailure> =>
    recordPage({ context, address, runtimeExpressions, contentPatterns, secretPatterns, examinedScripts });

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
    checkPlainHttp: (target) => askOverPlainHttp(context, target),
    close: () => browser.close(),
  };
};
