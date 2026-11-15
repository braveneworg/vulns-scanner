import { buildObservation, findingNames, headersWith } from '@/lib/scanner/test-utils/observation-fixture';
import type { AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { PageLoad } from '@/lib/scanner/types/PageLoader';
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
    browser: {
      loadPage: () => Promise.resolve(load),
      readRobotsFile: () => Promise.resolve({ status: 'missing' }),
      checkPlainHttp: () => Promise.resolve('not-checked'),
    },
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
