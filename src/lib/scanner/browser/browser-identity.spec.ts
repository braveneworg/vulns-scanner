/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { CHROME_IDENTITY as CHROME, NAVIGATION_ACCEPT } from '@/lib/scanner/test-utils/browser-identity-fixture';

import { type BrowserIdentity, navigationHeaders, presentAsChrome, readChromeIdentity } from './browser-identity';

/** What headless Chromium 159 on an Apple-silicon Mac says about itself, as recorded from a real run. */
const HEADLESS_USER_AGENT =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/159.0.8154.6 Safari/537.36';

interface Hints {
  brands: { brand: string; version: string }[];
  fullVersionList: { brand: string; version: string }[];
  mobile: boolean;
  platform: string;
  platformVersion: string;
  architecture: string;
  bitness: string;
  model: string;
  wow64: boolean;
  formFactors: string[];
}

const HEADLESS_HINTS: Hints = {
  brands: [
    { brand: 'HeadlessChrome', version: '159' },
    { brand: 'Not/A)Brand', version: '8' },
    { brand: 'Chromium', version: '159' },
  ],
  fullVersionList: [
    { brand: 'HeadlessChrome', version: '159.0.8154.6' },
    { brand: 'Not/A)Brand', version: '8.0.0.0' },
    { brand: 'Chromium', version: '159.0.8154.6' },
  ],
  mobile: false,
  platform: 'macOS',
  platformVersion: '26.7.3',
  architecture: 'arm',
  bitness: '64',
  model: '',
  wow64: false,
  formFactors: ['Desktop'],
};

interface ProbeAnswers {
  userAgent?: string;
  hints?: Hints;
  /** The navigation's response, or null when the browser gives none. */
  accept?: string | null;
  /** Set to make the page fail when asked about itself. */
  evaluateError?: Error;
}

type RouteHandler = (route: { fulfill: (response: object) => Promise<void> }) => Promise<void> | void;

/**
 * A browser that answers the probe as Chromium does. The page runs the
 * function it is handed, as the browser would, against a `navigator` that says
 * what the given browser says.
 */
const probeBrowser = ({
  userAgent = HEADLESS_USER_AGENT,
  hints = HEADLESS_HINTS,
  accept = NAVIGATION_ACCEPT,
  evaluateError,
}: ProbeAnswers = {}) => {
  const handlers = new Map<string, RouteHandler>();
  const fulfill = vi.fn().mockResolvedValue(undefined);
  const getHighEntropyValues = vi.fn().mockResolvedValue(hints);
  const page = {
    route: vi.fn((address: string, handler: RouteHandler) => {
      handlers.set(address, handler);

      return Promise.resolve();
    }),
    goto: vi.fn(async (address: string) => {
      // A routed address is answered by its handler; anything else would go to the network.
      await handlers.get(address)?.({ fulfill });

      return accept === null ? null : { request: () => ({ headers: () => ({ accept }) }) };
    }),
    evaluate: vi.fn(<Argument, Result>(read: (argument: Argument) => Result, argument: Argument) =>
      evaluateError === undefined ? Promise.resolve(read(argument)) : Promise.reject(evaluateError)
    ),
  };
  const context = { newPage: vi.fn().mockResolvedValue(page), close: vi.fn().mockResolvedValue(undefined) };
  const browser = { newContext: vi.fn().mockResolvedValue(context) };

  vi.stubGlobal('navigator', { userAgent, userAgentData: { getHighEntropyValues } });

  return { browser: browser as never, context, page, fulfill, getHighEntropyValues };
};

describe('readChromeIdentity', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('gives the user agent Chrome itself sends: the HeadlessChrome name dropped, only the major version kept', async () => {
    const { browser } = probeBrowser();

    await expect(readChromeIdentity(browser)).resolves.toMatchObject({ userAgent: CHROME.userAgent });
  });

  it('names Google Chrome in place of HeadlessChrome among the brands, keeping their order and versions', async () => {
    const { browser } = probeBrowser();

    await expect(readChromeIdentity(browser)).resolves.toMatchObject({
      metadata: { brands: CHROME.metadata.brands },
    });
  });

  it('does the same in the full version list a Target may ask for', async () => {
    const { browser } = probeBrowser();

    await expect(readChromeIdentity(browser)).resolves.toMatchObject({
      metadata: { fullVersionList: CHROME.metadata.fullVersionList },
    });
  });

  it('keeps what the browser says about the computer it runs on', async () => {
    const { browser } = probeBrowser();

    await expect(readChromeIdentity(browser)).resolves.toMatchObject({
      metadata: {
        mobile: false,
        platform: 'macOS',
        platformVersion: '26.7.3',
        architecture: 'arm',
        bitness: '64',
        model: '',
        wow64: false,
        formFactors: ['Desktop'],
      },
    });
  });

  it('asks the browser for every client hint a Target may ask for', async () => {
    const { browser, getHighEntropyValues } = probeBrowser();

    await readChromeIdentity(browser);

    expect(getHighEntropyValues).toHaveBeenCalledExactlyOnceWith([
      'architecture',
      'bitness',
      'formFactors',
      'fullVersionList',
      'model',
      'platformVersion',
      'wow64',
    ]);
  });

  it('records the Accept header the browser sends when it loads a page', async () => {
    const { browser } = probeBrowser();

    await expect(readChromeIdentity(browser)).resolves.toMatchObject({ navigationAccept: NAVIGATION_ACCEPT });
  });

  it('asks at an address that cannot exist, and answers it itself, so the question sends no request', async () => {
    const { browser, page, fulfill } = probeBrowser();

    await readChromeIdentity(browser);

    expect([page.goto.mock.calls[0]?.[0], fulfill.mock.calls.length]).toEqual(['https://browser-identity.invalid/', 1]);
  });

  it('asks over HTTPS, since a browser describes itself only to a secure page', async () => {
    const { browser, page } = probeBrowser();

    await readChromeIdentity(browser);

    expect(page.goto.mock.calls[0]?.[0]).toMatch(/^https:/);
  });

  it('asks in a browsing context of its own and closes it', async () => {
    const { browser, context } = probeBrowser();

    await readChromeIdentity(browser);

    expect(context.close).toHaveBeenCalledOnce();
  });

  it('closes that context even when the browser will not say what it is', async () => {
    const { browser, context } = probeBrowser({ evaluateError: new Error('userAgentData is undefined') });

    await readChromeIdentity(browser).catch(() => null);

    expect(context.close).toHaveBeenCalledOnce();
  });

  it('fails when the browser will not say what it is', async () => {
    const { browser } = probeBrowser({ evaluateError: new Error('userAgentData is undefined') });

    await expect(readChromeIdentity(browser)).rejects.toThrow('userAgentData is undefined');
  });

  it('fails when the page it asked from never answered', async () => {
    const { browser } = probeBrowser({ accept: null });

    await expect(readChromeIdentity(browser)).rejects.toThrow('gave no answer');
  });

  it.each([
    ['a user agent', { userAgent: HEADLESS_USER_AGENT.replace('HeadlessChrome', 'Chrome-Headless-Shell') }],
    ['a brand', { hints: { ...HEADLESS_HINTS, brands: [{ brand: 'HEADLESS SHELL', version: '159' }] } }],
    ['a full version', { hints: { ...HEADLESS_HINTS, fullVersionList: [{ brand: 'headless', version: '159.0' }] } }],
  ])('fails rather than let the scan go out headless when %s still says so', async (_where, answers) => {
    const { browser } = probeBrowser(answers);

    await expect(readChromeIdentity(browser)).rejects.toThrow('headless');
  });
});

describe('presentAsChrome', () => {
  const pageWithSession = () => {
    const session = { send: vi.fn().mockResolvedValue({}), detach: vi.fn().mockResolvedValue(undefined) };
    const context = { newCDPSession: vi.fn().mockResolvedValue(session) };
    const page = { context: () => context };

    return { page: page as never, context, session };
  };

  it('opens a session with the page itself', async () => {
    const { page, context } = pageWithSession();

    await presentAsChrome(page, CHROME);

    expect(context.newCDPSession).toHaveBeenCalledExactlyOnceWith(page);
  });

  it('gives the page Chrome’s user agent, client hints and a visitor’s languages', async () => {
    const { page, session } = pageWithSession();

    await presentAsChrome(page, CHROME);

    expect(session.send).toHaveBeenCalledExactlyOnceWith('Emulation.setUserAgentOverride', {
      userAgent: CHROME.userAgent,
      acceptLanguage: 'en-US,en',
      userAgentMetadata: CHROME.metadata,
    });
  });

  it('leaves the session open, because closing it would undo the change', async () => {
    const { page, session } = pageWithSession();

    await presentAsChrome(page, CHROME);

    expect(session.detach).not.toHaveBeenCalled();
  });
});

describe('navigationHeaders', () => {
  /** What Chrome sends besides its user agent when a visitor types an HTTPS address. */
  const SECURE_NAVIGATION = {
    'Upgrade-Insecure-Requests': '1',
    Accept: NAVIGATION_ACCEPT,
    'Accept-Encoding': 'gzip, deflate, br',
    'Accept-Language': 'en-US,en;q=0.9',
    'sec-ch-ua': '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"macOS"',
    'Sec-Fetch-Site': 'none',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-User': '?1',
    'Sec-Fetch-Dest': 'document',
  };

  it('sends what Chrome sends to an HTTPS address, leaving out Zstandard, which the request client cannot decode', () => {
    expect(navigationHeaders(CHROME, 'https://example.com/robots.txt')).toEqual(SECURE_NAVIGATION);
  });

  it('sends no client hints, no fetch metadata and no Brotli over plain HTTP, as Chrome does not', () => {
    expect(navigationHeaders(CHROME, 'http://example.com/')).toEqual({
      'Upgrade-Insecure-Requests': '1',
      Accept: NAVIGATION_ACCEPT,
      'Accept-Encoding': 'gzip, deflate',
      'Accept-Language': 'en-US,en;q=0.9',
    });
  });

  it.each(['http://localhost/', 'http://app.localhost/', 'http://127.0.0.1/', 'http://127.8.0.3/', 'http://[::1]/'])(
    'treats plain HTTP to this computer, %s, as Chrome does: as secure',
    (address) => {
      expect(navigationHeaders(CHROME, address)).toEqual(SECURE_NAVIGATION);
    }
  );

  it.each(['http://127.example.com/', 'http://localhost.example.com/'])(
    'does not mistake %s, a name that only looks local, for this computer',
    (address) => {
      expect(navigationHeaders(CHROME, address)).not.toHaveProperty('sec-ch-ua');
    }
  );

  it('says the browser is a phone when it says so itself', () => {
    const phone: BrowserIdentity = { ...CHROME, metadata: { ...CHROME.metadata, mobile: true } };

    expect(navigationHeaders(phone, 'https://example.com/')).toMatchObject({ 'sec-ch-ua-mobile': '?1' });
  });
});
