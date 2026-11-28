import 'server-only';

import { type Browser, type BrowserContext, chromium, type Page, type Response } from 'playwright-core';

import { isClientErrorStatus, isRedirectStatus, isSuccessStatus } from '@/lib/http-status';
import type { CodePattern } from '@/lib/scanner/types/CodePattern';
import type { Observation } from '@/lib/scanner/types/Observation';
import type { PageLoad } from '@/lib/scanner/types/PageLoad';
import type { PlainHttpBehaviour } from '@/lib/scanner/types/PlainHttpBehaviour';
import type { RobotsFile } from '@/lib/scanner/types/RobotsFile';
import type { RuntimeValue } from '@/lib/scanner/types/RuntimeValue';
import type { ScanBrowser } from '@/lib/scanner/types/ScanBrowser';
import type { SecretPattern } from '@/lib/scanner/types/SecretPattern';

import { type BrowserIdentity, navigationHeaders, presentAsChrome, readChromeIdentity } from './browser-identity';
import { describeLoadFailure, type LoadFailure } from './load-failure';
import { readRedirectCookies } from './redirect-cookies';
import { examineScripts, hasScriptPatterns, type ScriptExamination, type ScriptPatterns } from './script-examination';

/**
 * The only module that touches the headless browser (ADR 0003). Its job is to
 * turn an address into an Observation. Every request it makes looks like
 * Google Chrome's (see `browser-identity.ts`), and it never retries a page
 * that did not answer (ADR 0001).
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
/**
 * A form with no method submits with GET too, but that is how a form handled
 * by script is usually written, and such a form never submits on its own. Only
 * one that says GET is taken to mean it.
 */
const PASSWORD_FORM_USING_GET_SELECTOR = 'form[method="get" i]:has(input[type="password" i])';
const PASSWORD_SELECTOR = 'input[type="password" i]';
/** Longer than any real version; keeps a hostile page from handing back megabytes. */
const MAX_RUNTIME_VALUE_LENGTH = 64;
const MAX_VISIBLE_TEXT_LENGTH = 100_000;
const VISIBLE_TEXT_TIMEOUT_MS = 2000;
const NO_RESPONSE: Unreachable = { kind: 'unreachable', reason: 'The page could not be loaded.' };

export interface BrowserSession extends ScanBrowser {
  close: () => Promise<void>;
}

export interface BrowserSessionOptions {
  /** Expressions to evaluate in every page, from the advisory data's runtime signatures. */
  runtimeExpressions?: string[];
  /** Regular-expression sources to look for inside the script files a page loads. */
  contentPatterns?: string[];
  /** Kinds of secret to look for inside those script files and the page's own HTML. */
  secretPatterns?: SecretPattern[];
  /** Kinds of unsafe code to look for inside those script files and the page's own HTML. */
  codePatterns?: CodePattern[];
}

/** What the browser saw of a page, before the session adds what it knows about the certificate. */
type PageRecord = Omit<Observation, 'certificateProblem' | 'httpsUnavailable'>;

/** A navigation the browser abandoned because it distrusted a certificate. */
interface CertificateFailure {
  kind: 'certificate';
  problem: string;
  /** The address whose certificate was rejected: the one asked for, or one it redirected to. */
  failedAddress: string;
}

type Unreachable = Exclude<LoadFailure, { kind: 'certificate' }>;

type RecordFailure = Unreachable | CertificateFailure;

interface RecordOptions extends ScriptPatterns {
  context: BrowserContext;
  address: string;
  runtimeExpressions: string[];
  /** Script files already looked inside during this scan, by address. */
  examinedScripts: Map<string, ScriptExamination>;
  /** What every page of the scan presents itself as. */
  identity: BrowserIdentity;
}

/** What every page of one scan is loaded with, whichever address it is. */
type SessionSettings = Omit<RecordOptions, 'context' | 'address'>;

const originOf = (address: string): string => new URL(address).origin;

/**
 * No downloads, no service workers. Certificates are validated unless the
 * scan has to continue past one. The user agent is Chrome's for every request
 * the context makes, the two made outside a page included.
 */
const openContext = (
  browser: Browser,
  identity: BrowserIdentity,
  ignoreHTTPSErrors: boolean
): Promise<BrowserContext> =>
  browser.newContext({
    userAgent: identity.userAgent,
    ignoreHTTPSErrors,
    acceptDownloads: false,
    serviceWorkers: 'block',
  });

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
  | 'passwordFormsUsingGet'
  | 'hasPasswordField'
  | 'visibleText'
>;

/**
 * Where each form submits to. It runs inside the page, so it must stand alone.
 * A form's `action` property cannot be trusted for this: a field named
 * `action`, which many forms have, takes its place. The attribute is read
 * instead and resolved as the browser would; a form with none submits to the
 * page's own address.
 */
const submitAddresses = (forms: (SVGElement | HTMLElement)[]): string[] =>
  forms.flatMap((form) => {
    const action = form.getAttribute('action') ?? '';

    return URL.canParse(action, form.baseURI) ? [new URL(action, form.baseURI).href] : [];
  });

/**
 * Reads what the Checks need from the loaded page. `href` and `src` read as
 * properties are the addresses the browser resolved, not the text of the
 * attributes.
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
    formActions: await page.locator(FORM_SELECTOR).evaluateAll(submitAddresses),
    passwordFormsUsingGet: await page.locator(PASSWORD_FORM_USING_GET_SELECTOR).evaluateAll(submitAddresses),
    hasPasswordField: (await page.locator(PASSWORD_SELECTOR).count()) > 0,
    visibleText: visibleText.slice(0, MAX_VISIBLE_TEXT_LENGTH),
  };
};

/**
 * Notes the address of the navigation the browser gave up on. The error the
 * browser throws names only the address that was asked for; when a redirect
 * led to the certificate that failed, this is the only place its address shows.
 */
const watchFailedNavigation = (page: Page): { address: string | null } => {
  const failed: { address: string | null } = { address: null };

  page.on('requestfailed', (request) => {
    if (request.isNavigationRequest()) {
      failed.address = request.url();
    }
  });

  return failed;
};

const describeRecordFailure = (error: unknown, failedAddress: string): RecordFailure => {
  const failure = describeLoadFailure(error);

  return failure.kind === 'certificate' ? { ...failure, failedAddress } : failure;
};

/** Loads the page and records it. Anything that goes wrong here is put down to the Target. */
const loadAndRecord = async (page: Page, options: RecordOptions): Promise<PageRecord | RecordFailure> => {
  const { address, runtimeExpressions } = options;
  const failedNavigation = watchFailedNavigation(page);

  try {
    const scriptResponses = watchScripts(page, options);
    const response = await page.goto(address, { waitUntil: 'load', timeout: NAVIGATION_TIMEOUT_MS });

    if (response === null) {
      return NO_RESPONSE;
    }

    const pageAddress = response.url();

    return {
      pageAddress,
      statusCode: response.status(),
      responseHeaders: await response.headersArray(),
      redirectSetCookies: await readRedirectCookies(response),
      ...(await readMarkup(page)),
      runtimeValues: await askPage(page, runtimeExpressions),
      ...(await examineScripts({ page, pageAddress, responses: scriptResponses }, options)),
      // The scan asks this once, for the entry page; see `checkPlainHttp`.
      plainHttp: 'not-checked',
    };
  } catch (error) {
    return describeRecordFailure(error, failedNavigation.address ?? address);
  }
};

const recordPage = async (options: RecordOptions): Promise<PageRecord | RecordFailure> => {
  const { context, identity } = options;
  const page = await context.newPage();

  try {
    // Outside the Target's failures: a page the scan cannot present as Chrome is
    // the scan's own fault, and the page is never loaded as a headless browser.
    await presentAsChrome(page, identity);

    return await loadAndRecord(page, options);
  } finally {
    await page.close();
  }
};

const isFailure = <Failure extends RecordFailure>(record: PageRecord | Failure): record is Failure => 'kind' in record;

/**
 * The scan's browsing contexts. Every page loads in one that validates
 * certificates, so cookies carry from page to page as they would for a
 * visitor. A second, which accepts any certificate, is opened only when a
 * certificate fails and is used only for pages of the origins that failed:
 * the browser can be told to accept certificates for a whole context, not for
 * one origin. Inside such a page, a script from a third origin with a bad
 * certificate loads where a visitor's browser would have blocked it.
 */
interface ScanContexts {
  /** The context a page at this address loads in. */
  contextFor: (address: string) => Promise<BrowserContext>;
  /** Records that an origin's certificate failed and returns the context that accepts it. */
  distrust: (failure: CertificateFailure) => Promise<BrowserContext>;
  /** Copies the cookies of the context that accepts any certificate back to the one that validates. */
  returnCookies: () => Promise<void>;
  /** Why the browser distrusted the certificate of the origin a page ended up on, or null. */
  problemAt: (pageAddress: string) => string | null;
}

const openScanContexts = async (browser: Browser, identity: BrowserIdentity): Promise<ScanContexts> => {
  const strict = await openContext(browser, identity, false);
  const distrusted = new Map<string, string>();
  let lenient: BrowserContext | null = null;

  const openLenient = async (): Promise<BrowserContext> => {
    lenient ??= await openContext(browser, identity, true);

    return lenient;
  };

  return {
    contextFor: (address) => (distrusted.has(originOf(address)) ? openLenient() : Promise.resolve(strict)),
    distrust: async ({ failedAddress, problem }) => {
      const accepting = await openLenient();

      distrusted.set(originOf(failedAddress), problem);
      await accepting.addCookies(await strict.cookies());

      return accepting;
    },
    returnCookies: async () => {
      const accepting = await openLenient();

      await strict.addCookies(await accepting.cookies());
    },
    problemAt: (pageAddress) => distrusted.get(originOf(pageAddress)) ?? null,
  };
};

/**
 * The scan continues past a certificate problem and reports it as a Finding.
 * It continues from the address whose certificate failed, as a visitor who
 * chose to proceed would. That attempt died in the TLS handshake, before any
 * request was sent, so loading it is not a retry of a refused request.
 */
const loadPastCertificate = async (
  contexts: ScanContexts,
  failure: CertificateFailure,
  settings: SessionSettings
): Promise<PageRecord | Unreachable> => {
  const context = await contexts.distrust(failure);
  const pageRecord = await recordPage({ ...settings, context, address: failure.failedAddress });

  await contexts.returnCookies();

  // Rejected even by the context that accepts any certificate: there is no page to examine.
  return isFailure(pageRecord) && pageRecord.kind === 'certificate'
    ? { kind: 'unreachable', reason: pageRecord.problem }
    : pageRecord;
};

const readRobots = async (context: BrowserContext, target: string, identity: BrowserIdentity): Promise<RobotsFile> => {
  const address = `${target}/robots.txt`;

  try {
    const response = await context.request.get(address, {
      headers: navigationHeaders(identity, address),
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
const askOverPlainHttp = async (
  context: BrowserContext,
  target: string,
  identity: BrowserIdentity
): Promise<PlainHttpBehaviour> => {
  const { protocol, hostname } = new URL(target);

  if (protocol !== 'https:') {
    return 'served-over-http';
  }

  const address = `http://${hostname}/`;

  try {
    const response = await context.request.get(address, {
      headers: navigationHeaders(identity, address),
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

/**
 * Launches the headless browser and finds out how to present it as Chrome. A
 * browser that cannot be presented as Chrome is closed here, because no
 * session is handed back for the caller to close: there is no scan as a
 * headless browser.
 */
const launchBrowser = async (): Promise<{ browser: Browser; identity: BrowserIdentity }> => {
  const browser = await chromium.launch({ headless: true });

  try {
    return { browser, identity: await readChromeIdentity(browser) };
  } catch (error) {
    await browser.close();

    throw error;
  }
};

/** Launches the headless browser. The caller must `close()` the session when the scan ends. */
export const openBrowserSession = async ({
  runtimeExpressions = [],
  contentPatterns = [],
  secretPatterns = [],
  codePatterns = [],
}: BrowserSessionOptions = {}): Promise<BrowserSession> => {
  const { browser, identity } = await launchBrowser();
  const contexts = await openScanContexts(browser, identity);
  const settings: SessionSettings = {
    runtimeExpressions,
    contentPatterns,
    secretPatterns,
    codePatterns,
    examinedScripts: new Map<string, ScriptExamination>(),
    identity,
  };

  const toLoad = (pageRecord: PageRecord | Unreachable): PageLoad => {
    if (isFailure(pageRecord)) {
      return pageRecord;
    }

    const certificateProblem = contexts.problemAt(pageRecord.pageAddress);

    return { kind: 'loaded', observation: { ...pageRecord, certificateProblem, httpsUnavailable: false } };
  };

  return {
    loadPage: async (address) => {
      const pageRecord = await recordPage({ ...settings, context: await contexts.contextFor(address), address });

      return isFailure(pageRecord) && pageRecord.kind === 'certificate'
        ? toLoad(await loadPastCertificate(contexts, pageRecord, settings))
        : toLoad(pageRecord);
    },
    readRobotsFile: async (target) => readRobots(await contexts.contextFor(target), target, identity),
    checkPlainHttp: async (target) => askOverPlainHttp(await contexts.contextFor(target), target, identity),
    close: () => browser.close(),
  };
};
