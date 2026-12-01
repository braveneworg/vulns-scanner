/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import type { Browser, Page } from 'playwright-core';

/**
 * The scan presents itself as Google Chrome. Every request it makes carries
 * the headers Chrome of the same version sends, and nothing in them says the
 * browser is headless: not the user agent, not the client hints, and not a
 * missing `Accept-Language`. The headless browser is asked what it calls
 * itself and only its name is changed, so the version, the platform and the
 * order of the client-hint brands are always those of the browser installed.
 *
 * This replaces the rule that a scan identifies itself honestly. A blocked
 * scan still stops and is never retried, and nothing here reaches past the
 * headers: a page can still tell it is being driven (`navigator.webdriver`).
 */

/** One brand a browser names in its client hints, with that brand's version. */
export interface BrandVersion {
  brand: string;
  version: string;
}

/** What a browser says about itself in client hints, in the shape Chromium's DevTools protocol takes. */
export interface UserAgentMetadata {
  /** Sent in every `sec-ch-ua` header. */
  brands: BrandVersion[];
  /** Sent in `sec-ch-ua-full-version-list`, to a Target that asks for it. */
  fullVersionList: BrandVersion[];
  mobile: boolean;
  platform: string;
  platformVersion: string;
  architecture: string;
  bitness: string;
  model: string;
  wow64: boolean;
  formFactors: string[];
}

/** Everything a request needs to carry for the scan to look like Chrome. */
export interface BrowserIdentity {
  userAgent: string;
  metadata: UserAgentMetadata;
  /** The Accept header the browser sends when it loads a page. It changes between versions. */
  navigationAccept: string;
}

/**
 * The browser describes itself only to a secure page, so the question is put
 * to one over HTTPS. The address cannot exist (RFC 2606 reserves `.invalid`)
 * and is answered by the probe itself, so asking sends nothing anywhere.
 */
const PROBE_ADDRESS = 'https://browser-identity.invalid/';

/** The client hints a Target may ask for, beyond the brands, platform and `mobile` sent to every one. */
const HIGH_ENTROPY_HINTS = [
  'architecture',
  'bitness',
  'formFactors',
  'fullVersionList',
  'model',
  'platformVersion',
  'wow64',
];

const HEADLESS_BRAND = 'HeadlessChrome';
const CHROME_BRAND = 'Google Chrome';

/** The browser's product token. Chrome's own gives only the major version; the rest reads `0.0.0`. */
const PRODUCT_TOKEN = /(?:Headless)?Chrome\/(\d+)[\d.]*/;
const CHROME_PRODUCT_TOKEN = 'Chrome/$1.0.0.0';
const HEADLESS = /headless/i;

/**
 * The languages a visitor's Chrome is set to. Chrome turns the list into
 * `Accept-Language` itself, giving each language after the first a lower
 * weight, so the two constants must say the same.
 */
const LANGUAGES = 'en-US,en';
const ACCEPT_LANGUAGE = 'en-US,en;q=0.9';

/** What the browser answers when asked, before it is renamed. */
type OwnDescription = Omit<BrowserIdentity, 'navigationAccept'>;

interface UserAgentData {
  getHighEntropyValues: (hints: string[]) => Promise<UserAgentMetadata>;
}

/** Runs inside the probe page, so it must stand alone. */
const describeSelf = async (hints: string[]): Promise<OwnDescription> => {
  const { userAgent, userAgentData } = navigator as Navigator & { userAgentData: UserAgentData };
  const {
    brands,
    fullVersionList,
    mobile,
    platform,
    platformVersion,
    architecture,
    bitness,
    model,
    wow64,
    formFactors,
  } = await userAgentData.getHighEntropyValues(hints);

  return {
    userAgent,
    metadata: {
      brands,
      fullVersionList,
      mobile,
      platform,
      platformVersion,
      architecture,
      bitness,
      model,
      wow64,
      formFactors,
    },
  };
};

const asChromeBrand = ({ brand, version }: BrandVersion): BrandVersion => ({
  brand: brand === HEADLESS_BRAND ? CHROME_BRAND : brand,
  version,
});

/**
 * Renames the headless browser Google Chrome. If anything still says it is
 * headless afterwards, the browser has started naming itself some new way, and
 * the scan fails rather than go out as a headless browser.
 */
const asChrome = ({ userAgent, metadata }: OwnDescription, navigationAccept: string): BrowserIdentity => {
  const chrome: BrowserIdentity = {
    userAgent: userAgent.replace(PRODUCT_TOKEN, CHROME_PRODUCT_TOKEN),
    metadata: {
      ...metadata,
      brands: metadata.brands.map(asChromeBrand),
      fullVersionList: metadata.fullVersionList.map(asChromeBrand),
    },
    navigationAccept,
  };
  const names = [
    chrome.userAgent,
    ...[...chrome.metadata.brands, ...chrome.metadata.fullVersionList].map(({ brand }) => brand),
  ];

  if (names.some((name) => HEADLESS.test(name))) {
    throw new Error('The browser still says it is headless, and the scan will not go out as one.');
  }

  return chrome;
};

/**
 * Asks the headless browser what it says about itself and returns that as
 * Google Chrome would say it. The question is put in a browsing context of its
 * own, closed afterwards, so it leaves nothing behind in the scan's.
 */
export const readChromeIdentity = async (browser: Browser): Promise<BrowserIdentity> => {
  const context = await browser.newContext();

  try {
    const page = await context.newPage();

    await page.route(PROBE_ADDRESS, (route) => route.fulfill({ contentType: 'text/html', body: '' }));
    const response = await page.goto(PROBE_ADDRESS);

    if (response === null) {
      throw new Error('The browser gave no answer when asked what it is.');
    }

    const { accept } = response.request().headers();

    return asChrome(await page.evaluate(describeSelf, HIGH_ENTROPY_HINTS), accept);
  } finally {
    await context.close();
  }
};

/**
 * Has the page send Chrome's user agent, client hints and `Accept-Language`
 * with every request it makes, its frames and script files included. It must
 * be done before the page loads anything. The session is left open: closing
 * it would undo the change, and it ends when the page closes.
 */
export const presentAsChrome = async (page: Page, { userAgent, metadata }: BrowserIdentity): Promise<void> => {
  const session = await page.context().newCDPSession(page);

  await session.send('Emulation.setUserAgentOverride', {
    userAgent,
    acceptLanguage: LANGUAGES,
    userAgentMetadata: metadata,
  });
};

/** `sec-ch-ua`'s form: each brand quoted, with its version. */
const brandList = (brands: BrandVersion[]): string =>
  brands.map(({ brand, version }) => `"${brand}";v="${version}"`).join(', ');

/**
 * Chrome treats every name under `localhost`, and every loopback address, as
 * this computer. An address's parser writes any IPv4 host as four decimal
 * numbers (`127.1` becomes `127.0.0.1`), so the pattern need not allow for
 * other forms.
 */
const LOOPBACK_IPV4 = /^127\.\d+\.\d+\.\d+$/;

const isThisComputer = (hostname: string): boolean =>
  hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '[::1]' || LOOPBACK_IPV4.test(hostname);

/**
 * Chrome sends client hints and fetch metadata, and offers Brotli, only to
 * addresses it trusts: HTTPS ones and those of this computer.
 */
const isTrusted = (address: string): boolean => {
  const { protocol, hostname } = new URL(address);

  return protocol === 'https:' || isThisComputer(hostname);
};

/**
 * The headers Chrome sends, besides its user agent, when a visitor types an
 * address. They go on the requests a scan makes outside a page: robots.txt and
 * the plain-HTTP question. Chrome also offers Zstandard to a trusted address;
 * that is left out because the request client cannot decode it.
 */
export const navigationHeaders = (
  { metadata: { brands, mobile, platform }, navigationAccept }: BrowserIdentity,
  address: string
): Record<string, string> => {
  const common = {
    'Upgrade-Insecure-Requests': '1',
    Accept: navigationAccept,
    'Accept-Language': ACCEPT_LANGUAGE,
  };

  if (!isTrusted(address)) {
    return { ...common, 'Accept-Encoding': 'gzip, deflate' };
  }

  return {
    ...common,
    'Accept-Encoding': 'gzip, deflate, br',
    'sec-ch-ua': brandList(brands),
    'sec-ch-ua-mobile': mobile ? '?1' : '?0',
    'sec-ch-ua-platform': `"${platform}"`,
    'Sec-Fetch-Site': 'none',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-User': '?1',
    'Sec-Fetch-Dest': 'document',
  };
};
