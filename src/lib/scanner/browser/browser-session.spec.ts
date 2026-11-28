import { chromium } from 'playwright-core';

import { CHROME_IDENTITY } from '@/lib/scanner/test-utils/browser-identity-fixture';

import type * as BrowserIdentity from './browser-identity';
import { navigationHeaders, presentAsChrome, readChromeIdentity } from './browser-identity';
import { openBrowserSession } from './browser-session';
import { readUnseenSource } from './page-source';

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

const PASSWORD_FORM_USING_GET = 'form[method="get" i]:has(input[type="password" i])';

/** The forms that ask for a password and for GET. None unless a test adds one; emptied again after each test. */
const passwordFormsUsingGet: ReturnType<typeof form>[] = [];

/** What an empty page holds besides the text a visitor reads. */
const EMPTY_PAGE = '<html>\n<head>\n<body>';

/**
 * What the Scanned Page answers when asked for the parts of its own HTML a
 * visitor does not read: the text, null when it is too long, or an error when
 * the page cannot be asked. A test sets it; it is put back after each test.
 */
const unseen: { source: string | Error | null } = { source: EMPTY_PAGE };

const elementsFor = (selector: string): object[] => {
  if (selector === PASSWORD_FORM_USING_GET) {
    return passwordFormsUsingGet;
  }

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
  passwordFields: vi.fn().mockResolvedValue(1),
  bodyText: vi.fn().mockResolvedValue('Welcome to the shop'),
  locator: vi.fn(function locate(
    this: { passwordFields: () => Promise<number>; bodyText: () => Promise<string> },
    selector: string
  ) {
    return {
      all: () => Promise.resolve([metaTag("default-src 'self'"), metaTag(null)]),
      evaluateAll: <Result>(read: (elements: object[]) => Result) => Promise.resolve(read(elementsFor(selector))),
      count: () => this.passwordFields(),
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
    passwordFormsUsingGet.length = 0;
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
    it('presents the page as Chrome', async () => {
      const { page } = launchWith();
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/');

      expect(presentAsChrome).toHaveBeenCalledExactlyOnceWith(page, CHROME_IDENTITY);
    });

    it('does so before the page loads anything', async () => {
      const { page } = launchWith();
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/');

      expect(presentAsChrome).toHaveBeenCalledBefore(page.goto);
    });

    it('records the address after redirects, the status and the headers', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        kind: 'loaded',
        observation: {
          pageAddress: 'https://www.example.com/home',
          statusCode: 200,
          responseHeaders: [{ name: 'Server', value: 'nginx' }],
          certificateProblem: null,
          httpsUnavailable: false,
        },
      });
    });

    it('records the cookies the Target set on a redirect that led to the page', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { redirectSetCookies: ['sid=abc; Path=/'] },
      });
    });

    it('records the policies declared in meta tags, skipping a tag with no content', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { metaContentSecurityPolicies: ["default-src 'self'"] },
      });
    });

    it('records where the page’s links point, as the browser resolved them', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { links: ['https://www.example.com/about', 'mailto:hello@example.com'] },
      });
    });

    it('records the addresses of the scripts the page loaded', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { scriptAddresses: ['https://cdn.example.net/jquery-3.4.1.min.js'] },
      });
    });

    it('asks the running page for each expression it was given and records the text answers', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession({
        runtimeExpressions: ['window.jQuery.fn.jquery', 'window.Vue.version', 'window.missing.version'],
      });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { runtimeValues: [{ expression: 'window.jQuery.fn.jquery', value: '3.4.1' }] },
      });
    });

    it('wraps each expression so that one that throws in the page answers nothing', async () => {
      const { page } = launchWith();
      const { loadPage } = await openBrowserSession({ runtimeExpressions: ['window.jQuery.fn.jquery'] });

      await loadPage('https://example.com/');

      expect(page.evaluate).toHaveBeenCalledExactlyOnceWith(
        expect.stringMatching(
          /^\(\(\) => \{ try \{ return \(window\.jQuery\.fn\.jquery\); \} catch \{ return null; \} \}\)\(\)$/
        )
      );
    });

    it('truncates an overlong answer', async () => {
      const { page } = launchWith();

      page.evaluate.mockResolvedValue('9'.repeat(500));
      const { loadPage } = await openBrowserSession({ runtimeExpressions: ['window.jQuery.fn.jquery'] });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { runtimeValues: [{ value: '9'.repeat(64) }] },
      });
    });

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

    it('loads every page of a scan in one browsing context, as a visitor’s browser would', async () => {
      const { newContext } = launchWith();
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/');
      await loadPage('https://example.com/about');

      expect(newContext).toHaveBeenCalledOnce();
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

    it('records which pattern matched, the version it captured and the script it was in', async () => {
      launchWith(buildPage([bundle]));
      const { loadPage } = await open();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: {
          contentMatches: [{ pattern: BANNER, version: '3.6.0', scriptAddress: APP }],
          unexaminedScripts: [],
        },
      });
    });

    it('looks only at scripts, not at other files the page loads', async () => {
      launchWith(buildPage([resource('https://www.example.com/site.css', '/*! jQuery v1.0.0 */', 'stylesheet')]));
      const { loadPage } = await open();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { contentMatches: [] },
      });
    });

    it('does the matching in a separate blank page and closes it, so a slow match cannot stall the app', async () => {
      const { page } = launchWith(buildPage([bundle]));
      const { loadPage } = await open();

      await loadPage('https://example.com/');

      // Once for the Scanned Page's tab, once for the page the matching ran in.
      expect(page.close).toHaveBeenCalledTimes(2);
    });

    it('gives up on a script whose matching takes too long, and says which', async () => {
      vi.useFakeTimers();
      const page = buildPage([bundle]);

      page.evaluate.mockReturnValue(new Promise(() => undefined));
      launchWith(page);
      const { loadPage } = await open();
      const loading = loadPage('https://example.com/');

      await vi.advanceTimersByTimeAsync(3000);

      await expect(loading).resolves.toMatchObject({
        observation: { contentMatches: [], unexaminedScripts: [APP] },
      });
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

    it('does not look inside a script larger than 5 MB, and says which', async () => {
      const page = buildPage([resource(APP, `/*! jQuery v3.6.0 */${'x'.repeat(5_000_001)}`)]);

      launchWith(page);
      const { loadPage } = await open();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { contentMatches: [], unexaminedScripts: [APP] },
      });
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

    it('examines a script once per scan, however many pages load it', async () => {
      const { page } = launchWith(buildPage([bundle]));
      const { loadPage } = await open();

      await loadPage('https://example.com/');
      await loadPage('https://example.com/about');

      await expect(loadPage('https://example.com/contact')).resolves.toMatchObject({
        observation: { contentMatches: [{ version: '3.6.0' }] },
      });
      expect(page.evaluate).toHaveBeenCalledOnce();
    });

    it('truncates an overlong captured version', async () => {
      launchWith(buildPage([resource(APP, `/*! jQuery v${'9'.repeat(500)} */`)]));
      const { loadPage } = await open();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { contentMatches: [{ version: '9'.repeat(64) }] },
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

  describe('recording what the remaining Checks need', () => {
    it('records where each form submits to, even when a field named action hides the property', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { formActions: ['http://www.example.com/login', 'https://www.example.com/search'] },
      });
    });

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

    it('records where each form that asks for a password and for GET submits to', async () => {
      passwordFormsUsingGet.push(form('/login'));
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { passwordFormsUsingGet: ['https://www.example.com/login'] },
      });
    });

    it('records none for a page whose password forms do not ask for GET', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { passwordFormsUsingGet: [] },
      });
    });

    it('looks only for a form that says GET, in any letter case, and holds a password field', async () => {
      const { page } = launchWith();
      const { loadPage } = await openBrowserSession();

      await loadPage('https://example.com/');

      expect(page.locator).toHaveBeenCalledWith('form[method="get" i]:has(input[type="password" i])');
    });

    it('records whether the page has a password field', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { hasPasswordField: true },
      });
    });

    it('records that a page has no password field', async () => {
      const page = buildPage();

      page.passwordFields.mockResolvedValue(0);
      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { hasPasswordField: false },
      });
    });

    it('records the scripts that carry no integrity attribute', async () => {
      const { page } = launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { scriptsLackingIntegrity: ['https://cdn.example.net/jquery-3.4.1.min.js'] },
      });
      expect(page.locator).toHaveBeenCalledWith('script[src]:not([integrity])');
    });

    it('records the text a visitor sees, cut off at 100,000 characters', async () => {
      const page = buildPage();

      page.bodyText.mockResolvedValue('x'.repeat(150_000));
      launchWith(page);
      const { loadPage } = await openBrowserSession();
      const load = await loadPage('https://example.com/');

      expect(load).toMatchObject({
        observation: { visibleText: expect.toSatisfy((text: string) => text.length === 100_000) },
      });
    });

    it('records no text for a page whose body cannot be read', async () => {
      const page = buildPage();

      page.bodyText.mockRejectedValue(new Error('Timeout 2000ms exceeded'));
      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({ observation: { visibleText: '' } });
    });

    it('leaves the plain-HTTP question unanswered on the Observation, for the scan to fill in', async () => {
      launchWith();
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { plainHttp: 'not-checked' },
      });
    });
  });

  describe('looking inside script files for secrets and source maps', () => {
    const APP = 'https://www.example.com/app.3f9c.js';
    // Assembled at run time so that no credential-shaped text sits in this file.
    const fakeKey = ['AK', 'IA', 'Z'.repeat(16)].join('');
    const secretPatterns = [
      { kind: 'AWS access key', source: 'AKIA[0-9A-Z]{16}' },
      { kind: 'Broken', source: '(unclosed' },
    ];

    it('records a secret by kind, script and masked beginning only', async () => {
      launchWith(buildPage([resource(APP, `var config={key:"${fakeKey}"};`)]));
      const { loadPage } = await openBrowserSession({ secretPatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { secretSightings: [{ kind: 'AWS access key', masked: 'AKIA…', scriptAddress: APP }] },
      });
    });

    it('never lets the secret itself out of the browser', async () => {
      launchWith(buildPage([resource(APP, `var config={key:"${fakeKey}"};`)]));
      const { loadPage } = await openBrowserSession({ secretPatterns });

      expect(JSON.stringify(await loadPage('https://example.com/'))).not.toContain(fakeKey);
    });

    it('records a secret once per script, however often it appears', async () => {
      launchWith(buildPage([resource(APP, `a="${fakeKey}";b="${fakeKey}";`)]));
      const { loadPage } = await openBrowserSession({ secretPatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { secretSightings: [{}] },
      });
    });

    it.each([
      ['//# sourceMappingURL=app.3f9c.js.map', true],
      ['//@ sourceMappingURL=app.3f9c.js.map\n', true],
      ['var note = "see sourceMappingURL in the docs";', false],
    ])('reads a script ending %j as pointing to a source map: %s', async (ending, pointsToMap) => {
      launchWith(buildPage([resource(APP, `var a=1;\n${ending}`)]));
      const { loadPage } = await openBrowserSession({ secretPatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { sourceMapScripts: pointsToMap ? [APP] : [] },
      });
    });

    describe('in the page’s own HTML', () => {
      it('records a secret written into the page itself, with no script address', async () => {
        unseen.source = `<script>window.config={key:"${fakeKey}"};`;
        launchWith();
        const { loadPage } = await openBrowserSession({ secretPatterns });

        await expect(loadPage('https://example.com/')).resolves.toMatchObject({
          observation: { secretSightings: [{ kind: 'AWS access key', masked: 'AKIA…', scriptAddress: null }] },
        });
      });

      it('never lets that secret out of the browser either', async () => {
        unseen.source = `<script>window.config={key:"${fakeKey}"};`;
        launchWith();
        const { loadPage } = await openBrowserSession({ secretPatterns });

        expect(JSON.stringify(await loadPage('https://example.com/'))).not.toContain(fakeKey);
      });

      it.each([
        ['a comment', `<!-- staging key: ${fakeKey} -->`],
        ['an attribute', `<div id="app" data-page="{"props":{"key":"${fakeKey}"}}">`],
        ['a hidden field', `<input type="hidden" name="key" value="${fakeKey}">`],
      ])('records a secret left in %s', async (_description, source) => {
        unseen.source = `<html>\n<body>\n${source}`;
        launchWith();
        const { loadPage } = await openBrowserSession({ secretPatterns });

        await expect(loadPage('https://example.com/')).resolves.toMatchObject({
          observation: { secretSightings: [{ kind: 'AWS access key', masked: 'AKIA…', scriptAddress: null }] },
        });
      });

      it('lists secrets from script files and from the page together', async () => {
        unseen.source = `<script>k="${fakeKey}"`;
        launchWith(buildPage([resource(APP, `var config={key:"${fakeKey}"};`)]));
        const { loadPage } = await openBrowserSession({ secretPatterns });

        await expect(loadPage('https://example.com/')).resolves.toMatchObject({
          observation: { secretSightings: [{ scriptAddress: APP }, { scriptAddress: null }] },
        });
      });

      it('does not mistake library text in the page for a bundled library', async () => {
        unseen.source = '<script>/*! jQuery v3.4.1 */';
        launchWith();
        const { loadPage } = await openBrowserSession({
          secretPatterns,
          contentPatterns: [String.raw`jQuery v(\d+\.\d+\.\d+)`],
        });

        await expect(loadPage('https://example.com/')).resolves.toMatchObject({
          observation: { contentMatches: [] },
        });
      });

      it('asks the page for the parts of its HTML a visitor does not read, and for no more than 5 MB', async () => {
        const { page } = launchWith();
        const { loadPage } = await openBrowserSession({ secretPatterns });

        await loadPage('https://example.com/');

        expect(page.evaluate).toHaveBeenCalledWith(readUnseenSource, 5_000_000);
      });

      it('does not read the page’s own HTML at all when given neither secret nor code patterns', async () => {
        unseen.source = `<script>k="${fakeKey}"`;
        const { page } = launchWith();
        const { loadPage } = await openBrowserSession({ contentPatterns: ['x(1)'] });

        await loadPage('https://example.com/');

        expect(page.evaluate).not.toHaveBeenCalled();
      });

      it('says so when the page’s own HTML is too large to look inside', async () => {
        unseen.source = null;
        launchWith();
        const { loadPage } = await openBrowserSession({ secretPatterns });

        await expect(loadPage('https://example.com/')).resolves.toMatchObject({
          observation: { unexaminedScripts: ['https://www.example.com/home'], secretSightings: [] },
        });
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

    it('looks inside scripts when given only secret patterns', async () => {
      const { page } = launchWith(buildPage([resource(APP, 'var a=1;')]));
      const { loadPage } = await openBrowserSession({ secretPatterns });

      await loadPage('https://example.com/');

      expect(responseListeners(page)).toBe(1);
    });
  });

  describe('looking inside served code for unsafe code', () => {
    const APP = 'https://www.example.com/app.3f9c.js';
    const WRITES_ADDRESS = {
      kind: 'address-into-page',
      source: String.raw`document\.write\([^;]{0,80}?location\.href`,
    };
    const codePatterns = [WRITES_ADDRESS, { kind: 'broken', source: '(unclosed' }];
    const SHARE_LINK = `var a=1;document.write("<a href='"+location.href+"'>Share</a>");`;

    it('records unsafe code by kind, the code that matched and the script it was in', async () => {
      launchWith(buildPage([resource(APP, SHARE_LINK)]));
      const { loadPage } = await openBrowserSession({ codePatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: {
          codeSightings: [
            { kind: 'address-into-page', excerpt: `document.write("<a href='"+location.href`, scriptAddress: APP },
          ],
        },
      });
    });

    it('quotes code on one line, however it was laid out', async () => {
      launchWith(buildPage([resource(APP, 'document.write(\n      "<p>" +\n\t\tlocation.href)')]));
      const { loadPage } = await openBrowserSession({ codePatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { codeSightings: [{ excerpt: 'document.write( "<p>" + location.href' }] },
      });
    });

    it('cuts the code it quotes off at 200 characters', async () => {
      launchWith(buildPage([resource(APP, `eval(${'x'.repeat(500)})`)]));
      const { loadPage } = await openBrowserSession({ codePatterns: [{ kind: 'long', source: 'eval\\(x{1,500}' }] });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { codeSightings: [{ excerpt: `eval(${'x'.repeat(195)}` }] },
      });
    });

    it('records a pattern once per script, however often it matches', async () => {
      launchWith(buildPage([resource(APP, `${SHARE_LINK}${SHARE_LINK}`)]));
      const { loadPage } = await openBrowserSession({ codePatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { codeSightings: [{}] },
      });
    });

    it('lets letter case differ only for a pattern that says it may', async () => {
      launchWith(buildPage([resource(APP, 'sessionStorage.accessToken=t')]));
      const { loadPage } = await openBrowserSession({
        codePatterns: [
          { kind: 'any case', source: 'accesstoken', ignoreCase: true },
          { kind: 'exact case', source: 'accesstoken' },
        ],
      });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { codeSightings: [{ kind: 'any case', excerpt: 'accessToken' }] },
      });
    });

    it('records unsafe code in the page’s own HTML, with no script address', async () => {
      unseen.source = '<a href="#" onclick="document.write(location.href)">';
      launchWith();
      const { loadPage } = await openBrowserSession({ codePatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: {
          codeSightings: [{ kind: 'address-into-page', excerpt: 'document.write(location.href', scriptAddress: null }],
        },
      });
    });

    it('lists unsafe code from script files and from the page together', async () => {
      unseen.source = '<a href="#" onclick="document.write(location.href)">';
      launchWith(buildPage([resource(APP, SHARE_LINK)]));
      const { loadPage } = await openBrowserSession({ codePatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { codeSightings: [{ scriptAddress: APP }, { scriptAddress: null }] },
      });
    });

    it('looks inside scripts when given only code patterns', async () => {
      const { page } = launchWith(buildPage([resource(APP, 'var a=1;')]));
      const { loadPage } = await openBrowserSession({ codePatterns });

      await loadPage('https://example.com/');

      expect(responseListeners(page)).toBe(1);
    });

    it('reads the page’s own HTML when given only code patterns', async () => {
      const { page } = launchWith();
      const { loadPage } = await openBrowserSession({ codePatterns });

      await loadPage('https://example.com/');

      expect(page.evaluate).toHaveBeenCalledWith(readUnseenSource, 5_000_000);
    });

    it('records no unsafe code for a script it could not look inside', async () => {
      launchWith(buildPage([resource(APP, new Error('No resource with given identifier found'))]));
      const { loadPage } = await openBrowserSession({ codePatterns });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { codeSightings: [], unexaminedScripts: [APP] },
      });
    });

    it('records no unsafe code when it was given no patterns for it', async () => {
      launchWith(buildPage([resource(APP, SHARE_LINK)]));
      const { loadPage } = await openBrowserSession({ contentPatterns: ['x(1)'] });

      await expect(loadPage('https://example.com/')).resolves.toMatchObject({
        observation: { codeSightings: [] },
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

    it('answers served-over-http for a Target that was itself reached over HTTP', async () => {
      launchWith();
      const { checkPlainHttp } = await openBrowserSession();

      await expect(checkPlainHttp('http://example.com')).resolves.toBe('served-over-http');
    });

    it('makes no further request to learn that: loading the entry page already showed it', async () => {
      const { robotsGet } = launchWith();
      const { checkPlainHttp } = await openBrowserSession();

      await checkPlainHttp('http://example.com');

      expect(robotsGet).not.toHaveBeenCalled();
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

    const PROBLEM = 'The certificate has expired or is not yet valid.';

    it('continues past it and records the problem on the Observation', async () => {
      launchWith(buildDistrustedPage());
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://www.example.com/')).resolves.toMatchObject({
        kind: 'loaded',
        observation: { certificateProblem: 'The certificate has expired or is not yet valid.' },
      });
    });

    it('opens that second context as Chrome too', async () => {
      const { contexts } = launchWith(buildDistrustedPage());
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');

      expect(contexts.map(({ options }) => options.userAgent)).toEqual([
        CHROME_IDENTITY.userAgent,
        CHROME_IDENTITY.userAgent,
      ]);
    });

    it('presents the page it loads past the problem as Chrome too', async () => {
      launchWith(buildDistrustedPage());
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');

      expect(presentAsChrome).toHaveBeenCalledTimes(2);
    });

    it('opens a second browsing context that accepts the certificate, and keeps the first', async () => {
      const { contexts } = launchWith(buildDistrustedPage());
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');

      expect(contexts.map(({ options, close }) => [options.ignoreHTTPSErrors, close.mock.calls.length])).toEqual([
        [false, 0],
        [true, 0],
      ]);
    });

    it('opens that second context once, however many pages need it', async () => {
      const { contexts } = launchWith(buildDistrustedPage());
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');
      await loadPage('https://www.example.com/about');

      expect(contexts).toHaveLength(2);
    });

    it('loads later pages of the distrusted origin straight in the context that accepts it', async () => {
      const { contexts } = launchWith(buildDistrustedPage());
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');
      await loadPage('https://www.example.com/about');

      expect(contexts.map(({ newPage }) => newPage.mock.calls.length)).toEqual([1, 2]);
    });

    it('goes on validating certificates for pages of every other origin', async () => {
      const { contexts } = launchWith(buildDistrustedPage('https://old.example/'));
      const { loadPage } = await openBrowserSession();

      await loadPage('https://old.example/');
      await loadPage('https://www.example.com/about');

      expect(contexts.map(({ newPage }) => newPage.mock.calls.length)).toEqual([2, 1]);
    });

    it('pins the problem to the origin whose certificate failed, not to where the page ended up', async () => {
      // old.example has the bad certificate and redirects to www.example.com, which the fake page answers as.
      launchWith(buildDistrustedPage('https://old.example/'));
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://old.example/')).resolves.toMatchObject({
        observation: { pageAddress: 'https://www.example.com/home', certificateProblem: null },
      });
    });

    it('records the problem on a page that does end up on the origin whose certificate failed', async () => {
      const page = buildDistrustedPage('https://old.example/');

      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await loadPage('https://old.example/');
      page.goto.mockResolvedValue({ ...fakeResponse, url: () => 'https://old.example/legacy' });

      await expect(loadPage('https://old.example/legacy')).resolves.toMatchObject({
        observation: { certificateProblem: PROBLEM },
      });
    });

    it('finds the failed certificate behind a redirect, and continues from there as a visitor would', async () => {
      const page = buildDistrustedPage('https://old.example/landing');

      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/go');

      expect(page.goto.mock.calls.map(([address]) => address)).toEqual([
        'https://www.example.com/go',
        'https://old.example/landing',
      ]);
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

    it('carries cookies into the second context and back, so they follow the visitor', async () => {
      const { contexts } = launchWith(buildDistrustedPage());
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');

      expect(contexts.map(({ addCookies }) => addCookies.mock.calls)).toEqual([
        [[[{ name: 'lenient' }]]],
        [[[{ name: 'strict' }]]],
      ]);
    });

    it('reads robots.txt of a distrusted Target in the context that accepts its certificate', async () => {
      const { contexts, robotsGet } = launchWith(buildDistrustedPage());

      robotsGet.mockResolvedValue({ status: () => 404 });
      const { loadPage, readRobotsFile } = await openBrowserSession();

      await loadPage('https://www.example.com/');
      await readRobotsFile('https://www.example.com');

      expect(contexts.map(({ request }) => request.get.mock.calls.length)).toEqual([0, 1]);
    });

    it('records the problem on later pages of the same origin too', async () => {
      launchWith(buildDistrustedPage());
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');

      await expect(loadPage('https://www.example.com/about')).resolves.toMatchObject({
        observation: { certificateProblem: 'The certificate has expired or is not yet valid.' },
      });
    });

    it('does not blame a page of another origin for it', async () => {
      const page = buildDistrustedPage();

      launchWith(page);
      const { loadPage } = await openBrowserSession();

      await loadPage('https://www.example.com/');
      page.goto.mockResolvedValue({ ...fakeResponse, url: () => 'https://elsewhere.example/' });

      await expect(loadPage('https://www.example.com/out')).resolves.toMatchObject({
        observation: { certificateProblem: null },
      });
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

    it('reports it unreachable in plain words', async () => {
      launchWith(unansweredPage('ERR_NAME_NOT_RESOLVED'));
      const { loadPage } = await openBrowserSession();

      await expect(loadPage('https://example.com/')).resolves.toEqual({
        kind: 'unreachable',
        reason: 'Nothing answers at that name.',
      });
    });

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

    it('returns the file when the Target has one', async () => {
      const { robotsGet } = launchWith();

      robotsGet.mockResolvedValue(robotsAnswer(200, 'User-agent: *\nDisallow: /private'));
      const { readRobotsFile } = await openBrowserSession();

      await expect(readRobotsFile('https://example.com')).resolves.toEqual({
        status: 'found',
        text: 'User-agent: *\nDisallow: /private',
      });
    });

    it('reads only the first 500 KiB of an oversized file', async () => {
      const { robotsGet } = launchWith();

      robotsGet.mockResolvedValue(robotsAnswer(200, 'x'.repeat(600_000)));
      const { readRobotsFile } = await openBrowserSession();

      await expect(readRobotsFile('https://example.com')).resolves.toMatchObject({
        text: expect.toSatisfy((text: string) => text.length === 512_000),
      });
    });

    it.each([404, 410, 403])('treats %i as the Target having no robots.txt', async (status) => {
      const { robotsGet } = launchWith();

      robotsGet.mockResolvedValue(robotsAnswer(status));
      const { readRobotsFile } = await openBrowserSession();

      await expect(readRobotsFile('https://example.com')).resolves.toEqual({ status: 'missing' });
    });

    it.each([500, 503, 301])('treats %i as robots.txt being unavailable', async (status) => {
      const { robotsGet } = launchWith();

      robotsGet.mockResolvedValue(robotsAnswer(status));
      const { readRobotsFile } = await openBrowserSession();

      await expect(readRobotsFile('https://example.com')).resolves.toEqual({ status: 'unavailable' });
    });

    it('treats a failed request as robots.txt being unavailable', async () => {
      const { robotsGet } = launchWith();

      robotsGet.mockRejectedValue(new Error('apiRequestContext.get: socket hang up'));
      const { readRobotsFile } = await openBrowserSession();

      await expect(readRobotsFile('https://example.com')).resolves.toEqual({ status: 'unavailable' });
    });
  });
});
