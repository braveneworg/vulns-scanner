/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { BrowserIdentity } from '@/lib/scanner/browser/browser-identity';

/** The Accept header Chromium 159 sends when it loads a page, as recorded from a real run. */
export const NAVIGATION_ACCEPT =
  'text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7';

/** What a scan run by headless Chromium 159 on an Apple-silicon Mac presents itself as. */
export const CHROME_IDENTITY: BrowserIdentity = {
  userAgent:
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36',
  metadata: {
    brands: [
      { brand: 'Google Chrome', version: '159' },
      { brand: 'Not/A)Brand', version: '8' },
      { brand: 'Chromium', version: '159' },
    ],
    fullVersionList: [
      { brand: 'Google Chrome', version: '159.0.8154.6' },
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
  },
  navigationAccept: NAVIGATION_ACCEPT,
};

/**
 * What a Target must receive from a scan in `User-Agent`: Chrome's own product
 * token, which gives only the major version, and nothing that says headless.
 */
export const SENT_AS_CHROME = /^(?!.*Headless).* Chrome\/\d+\.0\.0\.0 /;

/** The same for the `sec-ch-ua` client hint: the Google Chrome brand, and no headless one. */
export const BRANDED_AS_CHROME = /^(?!.*Headless).*"Google Chrome";v="\d+"/;
