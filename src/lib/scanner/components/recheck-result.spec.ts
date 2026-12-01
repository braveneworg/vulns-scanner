/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { nvdCannotBeAsked as cannotBeAsked, nvdListing } from '@/lib/scanner/test-utils/nvd-lookups';
import { findingNames } from '@/lib/scanner/test-utils/observation-fixture';
import type { Advisory, AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { Finding } from '@/lib/scanner/types/Finding';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { recheckResult } from './recheck-result';

const advisory = (overrides: Partial<Advisory>): Advisory => ({
  summary: 'XSS',
  severity: 'Medium',
  identifiers: ['CVE-2020-11022'],
  references: [],
  range: { below: '3.5.0' },
  ...overrides,
});

const advisorySet = (jqueryAdvisories: Advisory[]): AdvisorySet => ({
  sourceName: 'Retire.js repository',
  asOf: '2027-03-01T00:00:00Z',
  libraries: [
    {
      name: 'jquery',
      signatures: { addressPatterns: [], fileNamePatterns: [], runtimeExpressions: [], contentPatterns: [] },
      advisories: jqueryAdvisories,
    },
  ],
});

const SIGHTINGS = [
  { pageAddress: 'https://example.com/', evidence: ['Loaded from https://example.com/jquery-3.4.1.js'] },
];

const weakness: Finding = {
  kind: 'weakness',
  checkId: 'missing-hsts',
  area: 'Transport',
  title: 'Missing HSTS header',
  severity: 'Medium',
  confidence: 'Confirmed',
  explanation: 'Explained.',
  remediation: 'Fix it.',
  sightings: [{ pageAddress: 'https://example.com/', evidence: [] }],
};

const staleComponent: Finding = {
  kind: 'component',
  component: 'jquery',
  version: '3.4.1',
  identifiedFrom: 'served-code',
  severity: 'Medium',
  confidence: 'Confirmed',
  advisories: [advisory({})],
  sightings: SIGHTINGS,
};

const savedResult: ScanResult = {
  enteredAddress: 'example.com',
  target: 'https://example.com',
  outcome: 'Complete',
  outcomeDetail: null,
  startedAt: '2026-11-14T10:00:00.000Z',
  finishedAt: '2026-11-14T10:00:05.000Z',
  scannedPages: [{ address: 'https://example.com/' }],
  findings: [weakness, staleComponent],
  pageBudget: 25,
  pagesAskedToAvoid: 0,
  pagesNotLoaded: 0,
  robotsFile: 'missing',
  advisorySource: 'Retire.js repository',
  advisoriesAsOf: '2026-11-11T21:21:53Z',
  advisoriesRecheckedAt: null,
  unexaminedScriptCount: 0,
  detectedComponents: [
    { name: 'jquery', version: '3.4.1', identifiedFrom: 'served-code', sightings: SIGHTINGS },
    { name: 'vue', version: '3.4.0', identifiedFrom: 'served-code', sightings: [] },
  ],
  checksPerformed: ['Missing HSTS header'],
};

const NOW = new Date('2027-03-02T09:30:00.000Z');
const LOOKED_UP_AT = '2027-03-02T09:29:58.000Z';

const listing = nvdListing(LOOKED_UP_AT);

const recheck = (
  result: ScanResult,
  advisories: AdvisorySet,
  lookUp: NvdAdvisoryLookup = cannotBeAsked
): Promise<ScanResult> => recheckResult(result, { advisories, lookUp, now: NOW });

/** A component the Target reported about itself, as a scan saves it. */
const nginx: DetectedComponent = {
  name: 'nginx',
  version: '1.18.0',
  identifiedFrom: 'self-report',
  sightings: [{ pageAddress: 'https://example.com/', evidence: ['Server: nginx/1.18.0'] }],
};

describe('recheckResult', () => {
  it('adds an Advisory published since the scan to the component it covers', async () => {
    const newer = advisorySet([advisory({}), advisory({ identifiers: ['CVE-2027-0001'], severity: 'Critical' })]);
    const { findings } = await recheck(savedResult, newer);

    expect(findings[0]).toMatchObject({
      kind: 'component',
      component: 'jquery',
      severity: 'Critical',
      advisories: [{ identifiers: ['CVE-2027-0001'] }, { identifiers: ['CVE-2020-11022'] }],
      sightings: SIGHTINGS,
    });
  });

  it('reports a component that had no Advisories when it was scanned', async () => {
    const cleanAtScan = { ...savedResult, findings: [weakness] };
    const { findings } = await recheck(cleanAtScan, advisorySet([advisory({ severity: 'High' })]));

    expect(findingNames(findings)).toEqual(['jquery@3.4.1', 'missing-hsts']);
  });

  it('drops a component Finding whose Advisories have all been withdrawn', async () => {
    const { findings } = await recheck(savedResult, advisorySet([]));

    expect(findingNames(findings)).toEqual(['missing-hsts']);
  });

  it('combines the newer Advisory data with the NVD answer a component carries when the NVD cannot be asked now', async () => {
    const fromNvd = advisory({
      summary: 'Description of CVE-2026-0001.',
      identifiers: ['CVE-2026-0001'],
      severity: 'Critical',
      range: null,
    });
    const lookedUp = {
      ...savedResult,
      detectedComponents: [
        {
          name: 'jquery',
          version: '3.4.1',
          identifiedFrom: 'served-code' as const,
          sightings: SIGHTINGS,
          nvd: { status: 'found' as const, advisories: [fromNvd], lookedUpAt: '2026-11-14T10:00:04.000Z' },
        },
      ],
    };
    const { findings } = await recheck(lookedUp, advisorySet([advisory({})]));

    expect(findings[0]).toMatchObject({
      component: 'jquery',
      severity: 'Critical',
      advisories: [{ identifiers: ['CVE-2026-0001'] }, { identifiers: ['CVE-2020-11022'] }],
    });
  });

  it('leaves Weaknesses exactly as the scan observed them', async () => {
    const { findings } = await recheck(savedResult, advisorySet([]));

    expect(findings).toEqual([weakness]);
  });

  describe('a component the Target reported about itself', () => {
    const reported: ScanResult = { ...savedResult, findings: [], detectedComponents: [nginx] };
    const sinceTheScan = advisory({ identifiers: ['CVE-2027-0002'], severity: 'High', range: null });

    // A re-check used to leave these alone, and the Report had to say so.
    it('is matched again too, and reported when the NVD now lists an Advisory for it', async () => {
      const { findings } = await recheck(reported, advisorySet([]), listing(sinceTheScan));

      expect(findings).toMatchObject([
        { component: 'nginx', version: '1.18.0', confidence: 'Unconfirmed', advisories: [sinceTheScan] },
      ]);
    });

    it('is no longer reported once the NVD lists nothing for it', async () => {
      const stale: Finding = {
        ...staleComponent,
        component: 'nginx',
        version: '1.18.0',
        identifiedFrom: 'self-report',
      };
      const { findings } = await recheck({ ...reported, findings: [stale] }, advisorySet([]), listing());

      expect(findings).toEqual([]);
    });
  });

  it('asks the NVD about every Detected Component it has a name for, however it was identified', async () => {
    const lookUp = vi.fn<NvdAdvisoryLookup>(cannotBeAsked);
    const both = { ...savedResult, detectedComponents: [...savedResult.detectedComponents, nginx] };

    await recheck(both, advisorySet([]), lookUp);

    expect(lookUp.mock.calls.map(([cpeName]) => cpeName)).toEqual([
      'cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*',
      'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*',
    ]);
  });

  it('saves what the NVD answered with each component, for the Report and for the next re-check', async () => {
    const { detectedComponents } = await recheck(savedResult, advisorySet([]), listing());

    expect(detectedComponents.map(({ nvd }) => nvd)).toEqual([
      { status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT },
      { status: 'not-known' },
    ]);
  });

  it('orders the re-checked Findings most serious first', async () => {
    const { findings } = await recheck(savedResult, advisorySet([advisory({ severity: 'Low' })]));

    expect(findingNames(findings)).toEqual(['missing-hsts', 'jquery@3.4.1']);
  });

  it('records the Advisory data it used and when the re-check was made', async () => {
    expect(await recheck(savedResult, advisorySet([]))).toMatchObject({
      advisorySource: 'Retire.js repository',
      advisoriesAsOf: '2027-03-01T00:00:00Z',
      advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z',
    });
  });

  it('changes nothing else about the scan', async () => {
    const rechecked = await recheck(savedResult, advisorySet([]));

    expect(rechecked).toMatchObject({
      startedAt: savedResult.startedAt,
      outcome: 'Complete',
      scannedPages: savedResult.scannedPages,
      detectedComponents: savedResult.detectedComponents,
    });
  });

  it('does not alter the saved result it was given', async () => {
    const before = structuredClone(savedResult);

    await recheck(savedResult, advisorySet([advisory({ severity: 'Critical' })]));

    expect(savedResult).toEqual(before);
  });
});
