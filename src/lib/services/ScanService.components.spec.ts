/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { buildObservation, findingNames, headersWith } from '@/lib/scanner/test-utils/observation-fixture';
import { opening } from '@/lib/scanner/test-utils/opening-browser';
import type { Advisory, AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';
import type { PageLoad } from '@/lib/scanner/types/PageLoad';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { runScan } from './ScanService';

const advisories: AdvisorySet = {
  sourceName: 'Retire.js repository',
  asOf: '2026-11-11T21:21:53Z',
  libraries: [
    {
      name: 'jquery',
      signatures: {
        addressPatterns: [],
        fileNamePatterns: ['jquery-(§§version§§)\\.js'],
        runtimeExpressions: [],
        contentPatterns: [],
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
    {
      name: 'vue',
      signatures: {
        addressPatterns: [],
        fileNamePatterns: ['vue-(§§version§§)\\.js'],
        runtimeExpressions: [],
        contentPatterns: [],
      },
      advisories: [
        {
          summary: 'ReDoS',
          severity: 'Low',
          identifiers: ['CVE-2024-9506'],
          references: [],
          range: { below: '3.0.0' },
        },
      ],
    },
  ],
};

const home: PageLoad = {
  kind: 'loaded',
  observation: buildObservation({
    headers: headersWith({}, 'Content-Security-Policy'),
    scriptAddresses: ['https://example.com/js/jquery-3.4.1.js', 'https://example.com/js/vue-3.4.0.js'],
  }),
};

const scan = (load: PageLoad, advisorySet?: AdvisorySet): Promise<ScanResult> =>
  runScan({
    entry: { enteredAddress: 'example.com', candidates: ['https://example.com/'], schemeTyped: true },
    openBrowser: opening({
      loadPage: () => Promise.resolve(load),
      readRobotsFile: () => Promise.resolve({ status: 'missing' }),
      checkPlainHttp: () => Promise.resolve('not-checked'),
    }),
    advisories: advisorySet,
    pause: () => Promise.resolve(),
  });

describe('runScan component detection', () => {
  it('reports a Detected Component with Advisories beside the Weaknesses, most serious first', async () => {
    const { findings } = await scan(home, advisories);

    expect(findingNames(findings)).toEqual([
      'jquery@3.4.1',
      'missing-content-security-policy',
      'missing-clickjacking-protection',
    ]);
  });

  it('records every Detected Component, with or without Advisories', async () => {
    await expect(scan(home, advisories)).resolves.toMatchObject({
      detectedComponents: [
        { name: 'jquery', version: '3.4.1' },
        { name: 'vue', version: '3.4.0' },
      ],
    });
  });

  it('records where each Detected Component was seen, so the result can be re-checked against newer Advisories', async () => {
    const { detectedComponents } = await scan(home, advisories);

    expect(detectedComponents.find(({ name }) => name === 'vue')?.sightings).toEqual([
      { pageAddress: 'https://example.com/', evidence: ['Loaded from https://example.com/js/vue-3.4.0.js'] },
    ]);
  });

  it('counts the script files that could not be looked inside, each once', async () => {
    const page: PageLoad = {
      kind: 'loaded',
      observation: buildObservation({
        unexaminedScripts: [
          'https://example.com/huge.js',
          'https://example.com/slow.js',
          'https://example.com/huge.js',
        ],
      }),
    };

    await expect(scan(page, advisories)).resolves.toMatchObject({ unexaminedScriptCount: 2 });
  });

  it('records which Advisory data was used and how current it was', async () => {
    await expect(scan(home, advisories)).resolves.toMatchObject({
      advisorySource: 'Retire.js repository',
      advisoriesAsOf: '2026-11-11T21:21:53Z',
    });
  });

  it('records the Advisory data even when the scan stopped at the entry page', async () => {
    await expect(scan({ kind: 'unreachable', reason: 'No answer.' }, advisories)).resolves.toMatchObject({
      outcome: 'Unreachable',
      advisorySource: 'Retire.js repository',
      detectedComponents: [],
    });
  });

  it('detects no components and says no Advisory data was used when given none', async () => {
    await expect(scan(home)).resolves.toMatchObject({
      advisorySource: null,
      advisoriesAsOf: null,
      detectedComponents: [],
      findings: [{ kind: 'weakness' }, { kind: 'weakness' }],
    });
  });
});

describe('runScan looking Detected Components up in the NVD', () => {
  const JQUERY_CPE = 'cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*';
  const LOOKED_UP_AT = '2026-11-28T12:00:00.000Z';
  const newer: Advisory = {
    summary: 'Description of CVE-2026-0001.',
    severity: 'Critical',
    identifiers: ['CVE-2026-0001'],
    references: ['https://nvd.nist.gov/vuln/detail/CVE-2026-0001'],
    range: null,
  };
  const listing =
    (...listed: Advisory[]): NvdAdvisoryLookup =>
    () =>
      Promise.resolve({ status: 'found', advisories: listed, lookedUpAt: LOOKED_UP_AT });

  const scanLookingUp = (
    lookupNvdAdvisories: NvdAdvisoryLookup,
    { load = home, signal }: { load?: PageLoad; signal?: AbortSignal } = {}
  ): Promise<ScanResult> =>
    runScan({
      entry: { enteredAddress: 'example.com', candidates: ['https://example.com/'], schemeTyped: true },
      openBrowser: opening({
        loadPage: () => Promise.resolve(load),
        readRobotsFile: () => Promise.resolve({ status: 'missing' }),
        checkPlainHttp: () => Promise.resolve('not-checked'),
      }),
      advisories,
      lookupNvdAdvisories,
      signal,
      pause: () => Promise.resolve(),
    });

  it('asks the NVD about a Detected Component by the name the NVD files it under', async () => {
    const lookUp = vi.fn(listing());

    await scanLookingUp(lookUp);

    expect(lookUp.mock.calls.map(([cpeName]) => cpeName)).toContain(JQUERY_CPE);
  });

  it('hands every lookup the scan’s cancel signal, so cancelling stops the lookup itself', async () => {
    const { signal } = new AbortController();
    const lookUp = vi.fn(listing());

    await scanLookingUp(lookUp, { signal });

    expect(lookUp.mock.calls.map(([, options]) => options?.signal)).toEqual([signal]);
  });

  it('reports the Advisories the NVD lists together with the Retire.js ones, in one Finding', async () => {
    const { findings } = await scanLookingUp(listing(newer));

    expect(findings.find((finding) => finding.kind === 'component' && finding.component === 'jquery')).toMatchObject({
      severity: 'Critical',
      confidence: 'Confirmed',
      advisories: [{ identifiers: ['CVE-2026-0001'] }, { identifiers: ['CVE-2020-11022'] }],
    });
  });

  it('reports a version no Retire.js Advisory covers when the NVD lists one', async () => {
    const page: PageLoad = {
      kind: 'loaded',
      observation: buildObservation({ scriptAddresses: ['https://example.com/js/jquery-3.7.1.js'] }),
    };
    const { findings } = await scanLookingUp(listing(newer), { load: page });

    expect(findingNames(findings)).toEqual(['jquery@3.7.1']);
  });

  it('records what the NVD answered on each Detected Component', async () => {
    const { detectedComponents } = await scanLookingUp(listing(newer));

    expect(detectedComponents.find(({ name }) => name === 'jquery')?.nvd).toEqual({
      status: 'found',
      advisories: [newer],
      lookedUpAt: LOOKED_UP_AT,
    });
  });

  it('asks about components and announced server software through the same lookup', async () => {
    const lookUp = vi.fn(listing());
    const announcing: PageLoad = {
      kind: 'loaded',
      observation: buildObservation({
        headers: headersWith({ Server: 'nginx/1.18.0' }),
        scriptAddresses: ['https://example.com/js/jquery-3.4.1.js'],
      }),
    };

    await scanLookingUp(lookUp, { load: announcing });

    expect(lookUp.mock.calls.map(([cpeName]) => cpeName)).toEqual(
      expect.arrayContaining([JQUERY_CPE, 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*'])
    );
  });

  // Not asking again after a cancel is the lookup's doing now: see NvdService.spec.ts.
  it('rejects with the reason when the scan is cancelled while it is looking components up', async () => {
    const controller = new AbortController();
    const reason = new Error('Cancelled by the user.');
    const lookUp = vi.fn<NvdAdvisoryLookup>(() => {
      controller.abort(reason);

      return Promise.resolve({ status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT });
    });
    const announcing: PageLoad = {
      kind: 'loaded',
      observation: buildObservation({
        headers: headersWith({ Server: 'nginx/1.18.0' }),
        scriptAddresses: ['https://example.com/js/jquery-3.4.1.js'],
      }),
    };

    await expect(scanLookingUp(lookUp, { load: announcing, signal: controller.signal })).rejects.toBe(reason);
  });
});
