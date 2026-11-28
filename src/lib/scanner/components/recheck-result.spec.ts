import { findingNames } from '@/lib/scanner/test-utils/observation-fixture';
import type { Advisory, AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { Finding } from '@/lib/scanner/types/Finding';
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
  serverSoftware: [],
  detectedComponents: [
    { name: 'jquery', version: '3.4.1', sightings: SIGHTINGS },
    { name: 'vue', version: '3.4.0', sightings: [] },
  ],
  checksPerformed: ['Missing HSTS header'],
};

const NOW = new Date('2027-03-02T09:30:00.000Z');

describe('recheckResult', () => {
  it('adds an Advisory published since the scan to the component it covers', () => {
    const newer = advisorySet([advisory({}), advisory({ identifiers: ['CVE-2027-0001'], severity: 'Critical' })]);
    const { findings } = recheckResult(savedResult, newer, NOW);

    expect(findings[0]).toMatchObject({
      kind: 'component',
      component: 'jquery',
      severity: 'Critical',
      advisories: [{ identifiers: ['CVE-2027-0001'] }, { identifiers: ['CVE-2020-11022'] }],
      sightings: SIGHTINGS,
    });
  });

  it('reports a component that had no Advisories when it was scanned', () => {
    const cleanAtScan = { ...savedResult, findings: [weakness] };
    const { findings } = recheckResult(cleanAtScan, advisorySet([advisory({ severity: 'High' })]), NOW);

    expect(findingNames(findings)).toEqual(['jquery@3.4.1', 'missing-hsts']);
  });

  it('drops a component Finding whose Advisories have all been withdrawn', () => {
    const { findings } = recheckResult(savedResult, advisorySet([]), NOW);

    expect(findingNames(findings)).toEqual(['missing-hsts']);
  });

  it('combines the newer Advisory data with the NVD answer each component carries, asking nothing itself', () => {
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
          sightings: SIGHTINGS,
          nvd: { status: 'found' as const, advisories: [fromNvd], lookedUpAt: '2026-11-14T10:00:04.000Z' },
        },
      ],
    };
    const { findings } = recheckResult(lookedUp, advisorySet([advisory({})]), NOW);

    expect(findings[0]).toMatchObject({
      component: 'jquery',
      severity: 'Critical',
      advisories: [{ identifiers: ['CVE-2026-0001'] }, { identifiers: ['CVE-2020-11022'] }],
    });
  });

  it('leaves Weaknesses exactly as the scan observed them', () => {
    const { findings } = recheckResult(savedResult, advisorySet([]), NOW);

    expect(findings).toEqual([weakness]);
  });

  it('keeps an Unconfirmed server-software Finding, which only a new lookup could change', () => {
    const server: Finding = { ...staleComponent, component: 'nginx', version: '1.18.0', confidence: 'Unconfirmed' };
    const { findings } = recheckResult({ ...savedResult, findings: [server] }, advisorySet([]), NOW);

    expect(findings).toEqual([server]);
  });

  it('orders the re-checked Findings most serious first', () => {
    const { findings } = recheckResult(savedResult, advisorySet([advisory({ severity: 'Low' })]), NOW);

    expect(findingNames(findings)).toEqual(['missing-hsts', 'jquery@3.4.1']);
  });

  it('records the Advisory data it used and when the re-check was made', () => {
    expect(recheckResult(savedResult, advisorySet([]), NOW)).toMatchObject({
      advisorySource: 'Retire.js repository',
      advisoriesAsOf: '2027-03-01T00:00:00Z',
      advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z',
    });
  });

  it('changes nothing else about the scan', () => {
    const rechecked = recheckResult(savedResult, advisorySet([]), NOW);

    expect(rechecked).toMatchObject({
      startedAt: savedResult.startedAt,
      outcome: 'Complete',
      scannedPages: savedResult.scannedPages,
      detectedComponents: savedResult.detectedComponents,
    });
  });

  it('does not alter the saved result it was given', () => {
    const before = structuredClone(savedResult);

    recheckResult(savedResult, advisorySet([advisory({ severity: 'Critical' })]), NOW);

    expect(savedResult).toEqual(before);
  });
});
