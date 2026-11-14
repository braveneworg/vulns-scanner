import 'server-only';

import { type Browser, type BrowserContext, chromium, type Page } from 'playwright-core';

import type { Observation, RuntimeValue } from '@/lib/scanner/types/Observation';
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
const NO_RESPONSE: LoadFailure = { kind: 'unreachable', reason: 'The page could not be loaded.' };

export interface BrowserSession extends ScanBrowser {
  close: () => Promise<void>;
}

/** What the browser saw of a page, before the session adds what it knows about the certificate. */
type PageRecord = Omit<Observation, 'certificateProblem' | 'httpsUnavailable'>;

interface DistrustedCertificate {
  /** The origin whose certificate the browser rejected. */
  origin: string;
  problem: string;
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

interface RecordOptions {
  context: BrowserContext;
  address: string;
  runtimeExpressions: string[];
}

const recordPage = async ({
  context,
  address,
  runtimeExpressions,
}: RecordOptions): Promise<PageRecord | LoadFailure> => {
  const page = await context.newPage();

  try {
    const response = await page.goto(address, { waitUntil: 'load', timeout: NAVIGATION_TIMEOUT_MS });

    if (response === null) {
      return NO_RESPONSE;
    }

    const metaTags = await page.locator(META_POLICY_SELECTOR).all();
    const metaContents = await Promise.all(metaTags.map((metaTag) => metaTag.getAttribute('content')));
    // `href` read as a property is the address the browser resolved, not the text of the attribute.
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
export interface BrowserSessionOptions {
  /** Expressions to evaluate in every page, from the advisory data's runtime signatures. */
  runtimeExpressions?: string[];
}

export const openBrowserSession = async ({
  runtimeExpressions = [],
}: BrowserSessionOptions = {}): Promise<BrowserSession> => {
  const browser = await chromium.launch({ headless: true });
  let context = await openContext(browser, false);
  let distrusted: DistrustedCertificate | null = null;

  const toLoad = (record: PageRecord): PageLoad => {
    const certificateProblem =
      distrusted !== null && new URL(record.pageAddress).origin === distrusted.origin ? distrusted.problem : null;

    return { kind: 'loaded', observation: { ...record, certificateProblem, httpsUnavailable: false } };
  };

  /**
   * The scan continues past a certificate problem and reports it as a Finding.
   * The first attempt failed in the TLS handshake, before any request was
   * sent, so loading again is not a retry of a refused request.
   */
  const loadPastCertificate = async (address: string, problem: string): Promise<PageLoad> => {
    await context.close();
    context = await openContext(browser, true);

    const record = await recordPage({ context, address, runtimeExpressions });

    if (isFailure(record)) {
      return { kind: 'unreachable', reason: record.kind === 'certificate' ? record.problem : record.reason };
    }

    // Redirects may have led elsewhere; the certificate that failed belongs to where the page ended up.
    distrusted = { origin: new URL(record.pageAddress).origin, problem };

    return toLoad(record);
  };

  return {
    loadPage: async (address) => {
      const record = await recordPage({ context, address, runtimeExpressions });

      if (!isFailure(record)) {
        return toLoad(record);
      }

      return record.kind === 'certificate' ? loadPastCertificate(address, record.problem) : record;
    },
    readRobotsFile: (target) => readRobots(context, target),
    close: () => browser.close(),
  };
};
