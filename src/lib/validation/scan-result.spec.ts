import { scanResultSchema } from './scan-result';

/**
 * Reading a saved result back. A result saved before software a Target
 * announced became a Detected Component kept it in a list of its own; such a
 * result must still open, in today's shape.
 */

const LOOKED_UP_AT = '2026-11-14T10:00:04.000Z';
const SIGHTINGS = [{ pageAddress: 'https://example.com/', evidence: ['Server: nginx/1.18.0'] }];

const advisory = {
  summary: 'Description of CVE-2021-23017.',
  severity: 'High',
  identifiers: ['CVE-2021-23017'],
  references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-23017'],
  range: null,
};

const weakness = {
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

/** A component Finding as it was saved before it recorded how its component was identified. */
const earlierFinding = (component: string, version: string, confidence: 'Confirmed' | 'Unconfirmed') => ({
  kind: 'component',
  component,
  version,
  severity: 'High',
  confidence,
  advisories: [advisory],
  sightings: SIGHTINGS,
});

const earlierSoftware = (overrides: Record<string, unknown> = {}) => ({
  product: 'nginx',
  version: '1.18.0',
  distribution: null,
  lookup: 'advisories',
  lookedUpAt: LOOKED_UP_AT,
  ...overrides,
});

/** A result as a scan saved it before this change, with the given parts. */
const earlier = (parts: Record<string, unknown> = {}) => ({
  enteredAddress: 'example.com',
  target: 'https://example.com',
  outcome: 'Complete',
  outcomeDetail: null,
  startedAt: '2026-11-14T10:00:00.000Z',
  finishedAt: '2026-11-14T10:00:05.000Z',
  scannedPages: [{ address: 'https://example.com/' }],
  findings: [],
  pageBudget: 25,
  pagesAskedToAvoid: 0,
  robotsFile: 'missing',
  advisorySource: 'Retire.js repository',
  advisoriesAsOf: '2026-11-11T21:21:53Z',
  advisoriesRecheckedAt: null,
  unexaminedScriptCount: 0,
  serverSoftware: [],
  detectedComponents: [],
  checksPerformed: [],
  ...parts,
});

const read = (saved: unknown) => scanResultSchema.parse(saved);

describe('scanResultSchema, reading a result saved in an earlier shape', () => {
  it('no longer carries a list of server software', () => {
    expect(read(earlier({ serverSoftware: [earlierSoftware()] }))).not.toHaveProperty('serverSoftware');
  });

  it('takes a component saved with no word on how it was identified as identified from served code', () => {
    const saved = earlier({ detectedComponents: [{ name: 'jquery', version: '3.4.1', sightings: [] }] });

    expect(read(saved).detectedComponents).toEqual([
      { name: 'jquery', version: '3.4.1', identifiedFrom: 'served-code', sightings: [] },
    ]);
  });

  it('turns server software into a Detected Component the Target reported about itself', () => {
    const saved = earlier({
      serverSoftware: [earlierSoftware()],
      findings: [earlierFinding('nginx', '1.18.0', 'Unconfirmed')],
    });

    expect(read(saved).detectedComponents).toEqual([
      {
        name: 'nginx',
        version: '1.18.0',
        identifiedFrom: 'self-report',
        sightings: SIGHTINGS,
        nvd: { status: 'found', advisories: [advisory], lookedUpAt: LOOKED_UP_AT },
      },
    ]);
  });

  it('lists it after the components identified from served code', () => {
    const saved = earlier({
      serverSoftware: [earlierSoftware({ lookup: 'not-known', lookedUpAt: null })],
      detectedComponents: [{ name: 'jquery', version: '3.4.1', sightings: [] }],
    });

    expect(read(saved).detectedComponents.map(({ name }) => name)).toEqual(['jquery', 'nginx']);
  });

  it('keeps the distribution its banner named', () => {
    const saved = earlier({ serverSoftware: [earlierSoftware({ distribution: 'Ubuntu' })] });

    expect(read(saved).detectedComponents).toMatchObject([{ distribution: 'Ubuntu' }]);
  });

  it.each([
    ['listed nothing', { lookup: 'none' }, { status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT }],
    ['could not be asked', { lookup: 'unavailable', lookedUpAt: null }, { status: 'unavailable' }],
    ['had no name for it', { lookup: 'not-known', lookedUpAt: null }, { status: 'not-known' }],
    // Never written by a scan, but a file can be edited: an answer with no date cannot be shown as one.
    ['answered with no date kept', { lookup: 'none', lookedUpAt: null }, { status: 'unavailable' }],
  ])('carries over that the NVD %s', (_case, software, nvd) => {
    const saved = earlier({ serverSoftware: [earlierSoftware(software)] });

    expect(read(saved).detectedComponents.map((component) => component.nvd)).toEqual([nvd]);
  });

  // Where it was seen was kept only on its Finding, and it had none.
  it('has no sightings for server software that no Advisory covered', () => {
    const saved = earlier({ serverSoftware: [earlierSoftware({ lookup: 'none' })] });

    expect(read(saved).detectedComponents).toMatchObject([{ name: 'nginx', sightings: [] }]);
  });

  it('records on an Unconfirmed component Finding that the Target reported the component', () => {
    const saved = earlier({ findings: [earlierFinding('nginx', '1.18.0', 'Unconfirmed')] });

    expect(read(saved).findings).toMatchObject([{ component: 'nginx', identifiedFrom: 'self-report' }]);
  });

  it('records on a Confirmed component Finding that the component was identified from served code', () => {
    const saved = earlier({ findings: [earlierFinding('jquery', '3.4.1', 'Confirmed')] });

    expect(read(saved).findings).toMatchObject([{ component: 'jquery', identifiedFrom: 'served-code' }]);
  });

  it('gives the Finding the distribution its server software was saved with', () => {
    const saved = earlier({
      serverSoftware: [earlierSoftware({ distribution: 'Ubuntu' })],
      findings: [earlierFinding('nginx', '1.18.0', 'Unconfirmed'), earlierFinding('PHP', '7.4.3', 'Unconfirmed')],
    });

    expect(read(saved).findings.map((finding) => 'distribution' in finding && finding.distribution)).toEqual([
      'Ubuntu',
      false,
    ]);
  });

  it('leaves a Weakness as it was saved', () => {
    expect(read(earlier({ findings: [weakness] })).findings).toEqual([weakness]);
  });
});

describe('scanResultSchema, reading a result saved in today’s shape', () => {
  const component = {
    name: 'nginx',
    version: '1.18.0',
    identifiedFrom: 'self-report',
    distribution: 'Ubuntu',
    sightings: SIGHTINGS,
    nvd: { status: 'found', advisories: [advisory], lookedUpAt: LOOKED_UP_AT },
  };
  const finding = {
    ...earlierFinding('nginx', '1.18.0', 'Unconfirmed'),
    identifiedFrom: 'self-report',
    distribution: 'Ubuntu',
  };
  const { serverSoftware: _gone, ...today } = earlier({ detectedComponents: [component], findings: [finding] });

  it('reads it back exactly as it was saved', () => {
    expect(read(today)).toEqual({ ...today, pagesNotLoaded: 0 });
  });

  // How a component was identified is what the Finding says, never what its Confidence suggests.
  it('believes what a Finding says about how its component was identified, whatever its Confidence', () => {
    const odd = { ...finding, identifiedFrom: 'served-code' };

    expect(read({ ...today, findings: [odd] }).findings).toMatchObject([{ identifiedFrom: 'served-code' }]);
  });

  it('refuses a component identified in a way it does not know', () => {
    const unknown = { ...today, detectedComponents: [{ ...component, identifiedFrom: 'guessed' }] };

    expect(scanResultSchema.safeParse(unknown).success).toBe(false);
  });
});
