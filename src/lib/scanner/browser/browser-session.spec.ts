import { chromium } from 'playwright-core';

import { CHROME_IDENTITY } from '@/lib/scanner/test-utils/browser-identity-fixture';

import type * as BrowserIdentity from './browser-identity';
import { navigationHeaders, presentAsChrome, readChromeIdentity } from './browser-identity';
import { openBrowserSession } from './browser-session';
import { readUnseenSource } from './page-source';

/**
 * The browser module against a stand-in for Playwright. What the module makes
 * of real pages is specified in the `*.browser.spec.ts` files beside this one,
 * which load them in real Chromium. A spec belongs here only when a fixture
 * Target cannot stage it: a fault (a timeout, a navigation with no response, a
 * body that cannot be read, a page that goes away), the plain-HTTP question,
 * which is always asked on port 80, or something the module's interface never
 * shows, such as whether a tab was closed or work was left undone.
 */
vi.mock('playwright-core', () => ({ chromium: { launch: vi.fn() } }));

// Both need a real page to act on; browser-identity.spec.ts tests them against one.
vi.mock('./browser-identity', async (importOriginal) => {
  const actual = await importOriginal<typeof BrowserIdentity>();

  return { ...actual, readChromeIdentity: vi.fn(), presentAsChrome: vi.fn() };
});

interface ContextOptions {
  ignoreHTTPSErrors: boolean;
  userAgent: string;
}

const redirectResponse = {
  url: () => 'https://www.example.com/',
  headersArray: () => Promise.resolve([{ name: 'Set-Cookie', value: 'sid=abc; Path=/' }]),
};

/** The page's response, reached through one redirect of the Target's own that set a cookie. */
const fakeResponse = {
  url: () => 'https://www.example.com/home',
  status: () => 200,
  headersArray: () => Promise.resolve([{ name: 'Server', value: 'nginx' }]),
  request: () => ({
    redirectedFrom: () => ({ response: () => Promise.resolve(redirectResponse), redirectedFrom: () => null }),
  }),
};

const metaTag = (content: string | null) => ({ getAttribute: () => Promise.resolve(content) });
const anchors = [{ href: 'https://www.example.com/about' }, { href: 'mailto:hello@example.com' }];

const scripts = [{ src: 'https://cdn.example.net/jquery-3.4.1.min.js' }];
const RUNTIME_ANSWERS = new Map<string, unknown>([
  ['window.jQuery.fn.jquery', '3.4.1'],
  ['window.Vue.version', 42],
]);

/**
 * A form as the page sees it. A field named `action` hides the form's own
 * `action` property, so that property is the field here, as it is in a browser.
 */
const form = (actionAttribute: string | null) => ({
  action: { name: 'action' },
  baseURI: 'https://www.example.com/home',
  getAttribute: (name: string) => (name === 'action' ? actionAttribute : null),
});

const DEFAULT_FORMS = [form('http://www.example.com/login'), form('/search')];

/** The page's forms. A test may replace them; they are put back after each test. */
const forms = [...DEFAULT_FORMS];

/** What an empty page holds besides the text a visitor reads. */
const EMPTY_PAGE = '<html>\n<head>\n<body>';

/**
 * What the Scanned Page answers when asked for the parts of its own HTML a
 * visitor does not read: the text, null when it is too long, or an error when
 * the page cannot be asked. A test sets it; it is put back after each test.
 */
const unseen: { source: string | Error | null } = { source: EMPTY_PAGE };

const elementsFor = (selector: string): object[] => {
  if (selector.startsWith('form')) {
    return forms;
  }

  return selector.startsWith('script') ? scripts : anchors;
};

interface FakeResource {
  url: () => string;
  request: () => { resourceType: () => string };
  text: () => Promise<string>;
}

const resource = (address: string, body: string | Error, resourceType = 'script'): FakeResource => ({
  url: () => address,
  request: () => ({ resourceType: () => resourceType }),
  text: () => (typeof body === 'string' ? Promise.resolve(body) : Promise.reject(body)),
});

type PageFunction = (argument: unknown) => unknown;

interface FakeFailedRequest {
  url: () => string;
  isNavigationRequest: () => boolean;
}

const failedRequest = (address: string, isNavigation = true): FakeFailedRequest => ({
  url: () => address,
  isNavigationRequest: () => isNavigation,
});

const buildPage = (resources: FakeResource[] = [], failedRequests: FakeFailedRequest[] = []) => ({
  goto: vi.fn().mockResolvedValue(fakeResponse),
  close: vi.fn().mockResolvedValue(undefined),
  // Hands over what the page's network did as soon as something listens for it.
  on: vi.fn((event: string, listener: (subject: FakeResource | FakeFailedRequest) => void) => {
    (event === 'requestfailed' ? failedRequests : resources).forEach(listener);
  }),
  // Stands in for the page. A function is run with its argument, as the browser would run it;
  // a string is answered by which known expression it contains.
  evaluate: vi.fn((source: string | PageFunction, argument?: unknown) => {
    // The one question put to the Scanned Page's own document, which a fake page does not have.
    if (source === readUnseenSource) {
      return unseen.source instanceof Error ? Promise.reject(unseen.source) : Promise.resolve(unseen.source);
    }

    if (typeof source === 'function') {
      return Promise.resolve(source(argument));
    }

    const known = [...RUNTIME_ANSWERS.keys()].find((expression) => source.includes(expression));

    return known === undefined
      ? Promise.reject(new Error('ReferenceError'))
      : Promise.resolve(RUNTIME_ANSWERS.get(known));
  }),
  bodyText: vi.fn().mockResolvedValue('Welcome to the shop'),
  locator: vi.fn(function locate(this: { bodyText: () => Promise<string> }, selector: string) {
    return {
      all: () => Promise.resolve([metaTag("default-src 'self'"), metaTag(null)]),
      evaluateAll: <Result>(read: (elements: object[]) => Result) => Promise.resolve(read(elementsFor(selector))),
      count: () => Promise.resolve(1),
      innerText: () => this.bodyText(),
    };
  }),
});

type FakePage = ReturnType<typeof buildPage>;

/** How many times something started listening for the page's responses, which is how script files are read. */
const responseListeners = (page: FakePage): number =>
  page.on.mock.calls.filter(([event]) => event === 'response').length;

interface FakeContext {
  options: ContextOptions;
  newPage: ReturnType<typeof vi.fn>;
  close: ReturnType<typeof vi.fn>;
  cookies: ReturnType<typeof vi.fn>;
  addCookies: ReturnType<typeof vi.fn>;
  request: { get: ReturnType<typeof vi.fn> };
}

const netError = (code: string): Error => new Error(`page.goto: net::${code} at https://example.com/`);

/** Wires a fake browser whose every context serves the given page. */
const launchWith = (page: FakePage = buildPage()) => {
  const robotsGet = vi.fn();
  const contexts: FakeContext[] = [];
  const newContext = vi.fn((options: ContextOptions) => {
    const context: FakeContext = {
      options,
      newPage: vi.fn().mockResolvedValue(page),
      close: vi.fn().mockResolvedValue(undefined),
      // Each context keeps its own cookies; they are named after it so a test can tell them apart.
      cookies: vi.fn().mockResolvedValue([{ name: options.ignoreHTTPSErrors ? 'lenient' : 'strict' }]),
      addCookies: vi.fn().mockResolvedValue(undefined),
      request: { get: vi.fn((...request: unknown[]) => robotsGet(...request)) },
    };

    contexts.push(context);

    return Promise.resolve(context);
  });
  const close = vi.fn().mockResolvedValue(undefined);
  const browser = { newContext, close };

  vi.mocked(chromium.launch).mockResolvedValue(browser as never);
  vi.mocked(readChromeIdentity).mockResolvedValue(CHROME_IDENTITY);
  vi.mocked(presentAsChrome).mockResolvedValue(undefined);

  return { browser, newContext, close, contexts, page, robotsGet };
};

describe('openBrowserSession', () => {
  afterEach(() => {
    unseen.source = EMPTY_PAGE;
    forms.splice(0, forms.length, ...DEFAULT_FORMS);
  });

  it('launches a headless browser', async () => {
    launchWith();

    await openBrowserSession();

    expect(chromium.launch).toHaveBeenCalledExactlyOnceWith({ headless: true });
  });

  it('asks the browser it launched what it calls itself, once', async () => {
    const { browser } = launchWith();

    await openBrowserSession();

    expect(readChromeIdentity).toHaveBeenCalledExactlyOnceWith(browser);
  });

  it('fails rather than scan as a headless browser when that cannot be found out', async () => {
    launchWith();
    vi.mocked(readChromeIdentity).mockRejectedValueOnce(new Error('The browser still says it is headless'));

    await expect(openBrowserSession()).rejects.toThrow('headless');
  });

  it('closes the browser it launched when it fails that way, since no session is handed back to close it', async () => {
    const { close } = launchWith();

    vi.mocked(readChromeIdentity).mockRejectedValueOnce(new Error('The browser still says it is headless'));

    await openBrowserSession().catch(() => null);

    expect(close).toHaveBeenCalledOnce();
  });

  it('opens its browsing context as Chrome, validating certificates, refusing downloads and blocking service workers', async () => {
    const { newContext } = launchWith();

    await openBrowserSession();

    expect(newContext).toHaveBeenCalledExactlyOnceWith({
      userAgent: CHROME_IDENTITY.userAgent,
      ignoreHTTPSErrors: false,
      acceptDownloads: false,
      serviceWorkers: 'block',
    });
  });

  it('closes the browser when the session is closed', async () => {
    const { close } = launchWith();
    const session = await openBrowserSession();

    await session.close();

    expect(close).toHaveBeenCalledOnce();
  });

  describe('loading a page that answers', () => {
    it('evaluates nothing in the page when given no expressions', async () => {
      const { page } = launchWith();
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/');

      expect(page.evaluate).not.toHaveBeenCalled();
    });

    it('closes the tab afterwards', async () => {
      const { page } = launchWith();
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/');

      expect(page.close).toHaveBeenCalledOnce();
    });
  });

  describe('looking inside script files for bundled libraries', () => {
    const BANNER = String.raw`/\*! jQuery v([0-9][0-9.a-z_\-]+)`;
    const APP = 'https://www.example.com/app.3f9c.js';
    const bundle = resource(APP, 'var a=1;/*! jQuery v3.6.0 | (c) OpenJS */var b=2;');
    const open = () => openBrowserSession({ contentPatterns: [BANNER, '(unclosed', 'never-matches-(x)'] });

    afterEach(() => {
      vi.useRealTimers();
    });

    it('does the matching in a separate blank page and closes it, so a slow match cannot stall the app', async () => {
      const { page } = launchWith(buildPage([bundle]));
      const { loadPage } = await open();

      await loadPage('https://example.com/');

      // Once for the Scanned Page's tab, once for the page the matching ran in.
      expect(page.close).toHaveBeenCalledTimes(2);
    });

    it('still closes the page a slow match was abandoned in', async () => {
      vi.useFakeTimers();
      const page = buildPage([bundle]);

      page.evaluate.mockReturnValue(new Promise(() => undefined));
      launchWith(page);
      const { loadPage } = await open();
      const loading = loadPage('https://example.com/');

      await vi.advanceTimersByTimeAsync(3000);
      await loading;

      expect(page.close).toHaveBeenCalledTimes(2);
    });

    it('lists a script whose body could not be read', async () => {
      launchWith(buildPage([resource(APP, new Error('No resource with given identifier found'))]));
      const { loadPage } = await open();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { unexaminedScripts: [APP] },
      });
    });

    it('lists a script whose matching failed inside the browser', async () => {
      const page = buildPage([bundle]);

      page.evaluate.mockRejectedValue(new Error('Target page, context or browser has been closed'));
      launchWith(page);
      const { loadPage } = await open();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { unexaminedScripts: [APP] },
      });
    });

    it('reads no script bodies when it was given no patterns', async () => {
      const page = buildPage([bundle]);

      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/');

      expect([responseListeners(page), page.evaluate.mock.calls.length]).toEqual([0, 0]);
    });
  });

  // What a page's markup is recorded as is tested against a real page, in
  // browser-session.page-markup.browser.spec.ts. Two of those specs are kept
  // here as well: where a form submits to is worked out by a function that
  // runs inside the page, where coverage cannot see it, and running it in this
  // process is what keeps its branches measured.
  describe('recording what the remaining Checks need', () => {
    it('records the page’s own address for a form with no action, which is where it submits', async () => {
      forms.splice(0, forms.length, form(null));
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { formActions: ['https://www.example.com/home'] },
      });
    });

    it('leaves out a form whose action is not an address', async () => {
      forms.splice(0, forms.length, form('http://['), form('/search'));
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { formActions: ['https://www.example.com/search'] },
      });
    });

    it('records no text for a page whose body cannot be read', async () => {
      const page = buildPage();

      page.bodyText.mockRejectedValue(new Error('Timeout 2000ms exceeded'));
      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({ observation: { visibleText: '' } });
    });
  });

  describe('looking inside served code for secrets', () => {
    // Assembled at run time so that no credential-shaped text sits in this file.
    const fakeKey = ['AK', 'IA', 'Z'.repeat(16)].join('');
    const secretPatterns = [
      { kind: 'AWS access key', source: 'AKIA[0-9A-Z]{16}' },
      { kind: 'Broken', source: '(unclosed' },
    ];

    describe('in the page’s own HTML', () => {
      it('does not read the page’s own HTML at all when given neither secret nor code patterns', async () => {
        unseen.source = `<script>k="${fakeKey}"`;
        const { page } = launchWith();
        const { loadPage } = await openBrowserSession({ contentPatterns: ['x(1)'] });

        await loadPage('https://example.com/');

        expect(page.evaluate).not.toHaveBeenCalled();
      });

      it('says so when the page’s own HTML cannot be read', async () => {
        unseen.source = new Error('Execution context was destroyed');
        launchWith();
        const { loadPage } = await openBrowserSession({ secretPatterns });

        await expect(loadPage('https://example.com/')).resolves.toMatchObject({
          observation: { unexaminedScripts: ['https://www.example.com/home'], secretSightings: [] },
        });
      });

      it('says so when the matching fails inside the browser', async () => {
        unseen.source = `<script>k="${fakeKey}"`;
        const page = buildPage();

        page.evaluate.mockImplementation((source: unknown) =>
          source === readUnseenSource ? Promise.resolve(unseen.source) : Promise.reject(new Error('Target closed'))
        );
        launchWith(page);
        const { loadPage } = await openBrowserSession({ secretPatterns });

        await expect(loadPage('https://example.com/')).resolves.toMatchObject({
          observation: { unexaminedScripts: ['https://www.example.com/home'], secretSightings: [] },
        });
      });
    });
  });

  describe('looking inside served code for unsafe code', () => {
    const APP = 'https://www.example.com/app.3f9c.js';
    const WRITES_ADDRESS = {
      kind: 'address-into-page',
      source: String.raw`document\.write\([^;]{0,80}?location\.href`,
    };
    const codePatterns = [WRITES_ADDRESS, { kind: 'broken', source: '(unclosed' }];

    it('records no unsafe code for a script it could not look inside', async () => {
      launchWith(buildPage([resource(APP, new Error('No resource with given identifier found'))]));
      const { loadPage } = await openBrowserSession({ codePatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { codeSightings: [], unexaminedScripts: [APP] },
      });
    });
  });

  describe('asking whether plain HTTP is redirected', () => {
    const httpAnswer = (status: number, location?: string) => ({
      status: () => status,
      headers: () => (location === undefined ? {} : { location }),
    });

    it('asks for the front page over HTTP as Chrome would, without following redirects', async () => {
      const { robotsGet } = launchWith();

      robotsGet.mockResolvedValue(httpAnswer(301, 'https://example.com/'));
      const { checkPlainHttp } = await openBrowserSession();

      await checkPlainHttp('https://example.com');

      expect(robotsGet).toHaveBeenCalledExactlyOnceWith('http://example.com/', {
        headers: navigationHeaders(CHROME_IDENTITY, 'http://example.com/'),
        failOnStatusCode: false,
        maxRedirects: 0,
        timeout: 15_000,
      });
    });

    it.each([
      [301, 'https://example.com/', 'redirects-to-https'],
      [308, 'HTTPS://www.example.com/', 'redirects-to-https'],
      [302, 'http://www.example.com/', 'served-over-http'],
      [200, undefined, 'served-over-http'],
      [404, undefined, 'unknown'],
      [503, undefined, 'unknown'],
    ])('reads a %i answer with Location %s as %s', async (status, location, behaviour) => {
      const { robotsGet } = launchWith();

      robotsGet.mockResolvedValue(httpAnswer(status, location));
      const { checkPlainHttp } = await openBrowserSession();

      await expect(checkPlainHttp('https://example.com')).resolves.toBe(behaviour);
    });

    it('answers unknown when nothing listens on plain HTTP', async () => {
      const { robotsGet } = launchWith();

      robotsGet.mockRejectedValue(new Error('connect ECONNREFUSED'));
      const { checkPlainHttp } = await openBrowserSession();

      await expect(checkPlainHttp('https://example.com')).resolves.toBe('unknown');
    });

    it('keeps a non-standard HTTPS port out of the plain-HTTP address', async () => {
      const { robotsGet } = launchWith();

      robotsGet.mockResolvedValue(httpAnswer(200));
      const { checkPlainHttp } = await openBrowserSession();

      await checkPlainHttp('https://example.com:8443');

      expect(robotsGet.mock.calls[0]?.[0]).toBe('http://example.com/');
    });
  });

  describe('loading a page with a certificate problem', () => {
    /** A page whose first navigation dies in the handshake with the given address. */
    const buildDistrustedPage = (failedAddress = 'https://www.example.com/'): FakePage => {
      const page = buildPage([], [failedRequest(failedAddress)]);

      page.goto.mockRejectedValueOnce(netError('ERR_CERT_DATE_INVALID'));

      return page;
    };

    it('loads later pages of the distrusted origin straight in the context that accepts it', async () => {
      const { contexts } = launchWith(buildDistrustedPage());
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');
      await loadPage('https://www.example.com/about');

      expect(contexts.map(({ newPage }) => newPage.mock.calls.length)).toEqual([1, 2]);
    });

    it('ignores a failed request that was not a navigation when looking for the certificate', async () => {
      const page = buildPage([], [failedRequest('https://cdn.example.net/app.js', false)]);

      page.goto.mockRejectedValueOnce(netError('ERR_CERT_DATE_INVALID'));
      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');

      expect(page.goto.mock.calls.map(([address]) => address)).toEqual([
        'https://www.example.com/',
        'https://www.example.com/',
      ]);
    });

    it('reports the page unreachable if it then fails for another reason', async () => {
      const page = buildDistrustedPage();

      page.goto.mockRejectedValueOnce(netError('ERR_CONNECTION_REFUSED'));
      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://www.example.com/')).resolves.toEqual({
        kind: 'unreachable',
        reason: 'The address refused the connection.',
      });
    });

    it('gives up as unreachable if the certificate is rejected a second time', async () => {
      const page = buildDistrustedPage();

      page.goto.mockRejectedValueOnce(netError('ERR_CERT_DATE_INVALID'));
      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://www.example.com/')).resolves.toEqual({
        kind: 'unreachable',
        reason: 'The certificate has expired or is not yet valid.',
      });
    });
  });

  describe('a page it cannot present as Chrome', () => {
    const failToPresent = (): void => {
      vi.mocked(presentAsChrome).mockRejectedValueOnce(new Error('Protocol error: Target closed'));
    };

    it('fails the load, since the fault is the scan’s and not the Target’s', async () => {
      launchWith();
      failToPresent();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).rejects.toThrow('Target closed');
    });

    it('never loads it', async () => {
      const { page } = launchWith();

      failToPresent();
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/').catch(() => null);

      expect(page.goto).not.toHaveBeenCalled();
    });

    it('still closes the tab', async () => {
      const { page } = launchWith();

      failToPresent();
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/').catch(() => null);

      expect(page.close).toHaveBeenCalledOnce();
    });
  });

  describe('loading a page that does not answer', () => {
    const unansweredPage = (code: string): FakePage => {
      const page = buildPage();

      page.goto.mockRejectedValue(netError(code));

      return page;
    };

    it('does not try again', async () => {
      const { page } = launchWith(unansweredPage('ERR_CONNECTION_REFUSED'));
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/');

      expect(page.goto).toHaveBeenCalledOnce();
    });

    it('reports a navigation that produced no response as unreachable', async () => {
      const page = buildPage();

      page.goto.mockResolvedValue(null);
      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toEqual({
        kind: 'unreachable',
        reason: 'The page could not be loaded.',
      });
    });

    it('still closes the tab', async () => {
      const { page } = launchWith(unansweredPage('ERR_CONNECTION_REFUSED'));
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/');

      expect(page.close).toHaveBeenCalledOnce();
    });
  });

  describe('reading robots.txt', () => {
    const robotsAnswer = (status: number, text = '') => ({ status: () => status, text: () => Promise.resolve(text) });

    it('requests /robots.txt from the Target as Chrome would, without failing on an error status', async () => {
      const { robotsGet } = launchWith();

      robotsGet.mockResolvedValue(robotsAnswer(200));
      const { readRobotsFile } = await openBrowserSession();

      await readRobotsFile('https://example.com');

      expect(robotsGet).toHaveBeenCalledExactlyOnceWith('https://example.com/robots.txt', {
        headers: navigationHeaders(CHROME_IDENTITY, 'https://example.com/robots.txt'),
        failOnStatusCode: false,
        maxRedirects: 5,
        timeout: 15_000,
      });
    });
  });
});
