/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { type FixtureTarget, page, script, startFixtureTarget } from '@/lib/scanner/test-utils/fixture-target';
import { FAKE_KEY } from '@/lib/scanner/test-utils/inspection-fixture';
import { openInstalledBrowser } from '@/lib/scanner/test-utils/installed-browser';
import { findingNames } from '@/lib/scanner/test-utils/observation-fixture';
import type { AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { OpenedScanBrowser } from '@/lib/scanner/types/OpenScanBrowser';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { runScan } from './ScanService';

/**
 * A whole scan in the real headless browser, opened through the browser module
 * as the app opens it, of a fixture Target on this computer. Every other spec of `runScan` hands it
 * a browser that answers what the spec says. Here the browser answers only
 * what the scan asked it to look for, so what is asked for and what is then
 * matched have to agree for anything to be found.
 */

const ADVISORIES: AdvisorySet = {
  sourceName: 'Retire.js repository',
  asOf: '2026-11-11T21:21:53Z',
  libraries: [
    {
      name: 'jquery',
      signatures: {
        addressPatterns: [],
        fileNamePatterns: [],
        runtimeExpressions: ['window.jQuery.fn.jquery'],
        contentPatterns: ['/\\*! jQuery v(§§version§§)'],
      },
      advisories: [
        {
          summary: 'XSS',
          severity: 'High',
          identifiers: ['CVE-2020-11022'],
          references: [],
          range: { below: '3.5.0' },
        },
      ],
    },
  ],
};

describe('runScan, in the real headless browser', () => {
  let target: FixtureTarget;
  let result: ScanResult;
  let opened: OpenedScanBrowser[];

  beforeAll(async () => {
    target = await startFixtureTarget();
    opened = [];

    target.serve('/', page('<p>Shop</p><script src="/bundle.js"></script><a href="/about">About</a>'));
    target.serve('/about', page(`<p>About</p><script>var config = { key: "${FAKE_KEY}" };</script>`));
    target.serve('/bundle.js', script('/*! jQuery v3.4.1 | (c) */ window.jQuery = { fn: { jquery: "3.4.1" } };'));

    // The scan opens the browser, so the Target is up first. Where the browser is not installed the scan
    // rejects with the install command, and the Target is closed again before that is passed on.
    result = await runScan({
      entry: { enteredAddress: target.origin, candidates: [target.at('/')], schemeTyped: true },
      openBrowser: async (search) => {
        const browser = await openInstalledBrowser(search);

        opened.push(browser);

        return browser;
      },
      advisories: ADVISORIES,
      pause: () => Promise.resolve(),
    }).catch(async (error: unknown) => {
      await target.close();

      throw error;
    });

    return async (): Promise<void> => {
      await target.close();
    };
  });

  it('completes, having followed the Target’s own link', () => {
    expect([result.outcome, result.scannedPages.map(({ address }) => address)]).toEqual([
      'Complete',
      [target.at('/'), target.at('/about')],
    ]);
  });

  it('identifies a component from the code the Target served, by both ways the browser was asked to look', () => {
    expect(result.detectedComponents).toMatchObject([
      {
        name: 'jquery',
        version: '3.4.1',
        identifiedFrom: 'served-code',
        sightings: [
          {
            pageAddress: target.at('/'),
            evidence: ['The running page reported version 3.4.1', `Found in the code of ${target.at('/bundle.js')}`],
          },
        ],
      },
    ]);
  });

  it('reports the component the Advisory data covers, and the secret a Check looks for in a page’s own HTML', () => {
    expect(findingNames(result.findings)).toEqual(expect.arrayContaining(['jquery@3.4.1', 'secret-in-served-code']));
  });

  it('opened one browser, and left it closed', async () => {
    const stillOpen = await Promise.all(
      opened.map((browser) =>
        browser.loadPage(target.at('/')).then(
          () => true,
          () => false
        )
      )
    );

    expect(stillOpen).toEqual([false]);
  });
});
