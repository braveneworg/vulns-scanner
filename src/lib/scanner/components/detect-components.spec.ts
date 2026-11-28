import { buildObservation } from '@/lib/scanner/test-utils/observation-fixture';
import type { Advisory, Library } from '@/lib/scanner/types/AdvisorySet';
import type { DetectedComponent } from '@/lib/scanner/types/DetectedComponent';

import { componentFindings, contentPatternsOf, detectComponents, runtimeExpressionsOf } from './detect-components';

const JQUERY_GLOBAL = '(window.jQuery || window.$).fn.jquery';

const jquery: Library = {
  name: 'jquery',
  signatures: {
    addressPatterns: ['/(§§version§§)/jquery(\\.min)?\\.js'],
    fileNamePatterns: ['jquery-(§§version§§)(\\.min)?\\.js'],
    runtimeExpressions: [JQUERY_GLOBAL, "require('jquery').fn.jquery"],
    contentPatterns: ['/\\*! jQuery v(§§version§§)'],
  },
  advisories: [
    {
      summary: 'XSS with location.hash',
      severity: 'Medium',
      identifiers: ['CVE-2011-4969'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2011-4969'],
      range: { below: '1.6.3' },
    },
    {
      summary: 'Regex in its jQuery.htmlPrefilter sometimes may introduce XSS',
      severity: 'High',
      identifiers: ['CVE-2020-11022'],
      references: [],
      range: { atOrAbove: '1.2.0', below: '3.5.0' },
    },
  ],
};

const broken: Library = {
  name: 'broken',
  signatures: { addressPatterns: ['(unclosed'], fileNamePatterns: [], runtimeExpressions: [], contentPatterns: [] },
  advisories: jquery.advisories,
};

const LIBRARIES = [broken, jquery];
const HOME = 'https://example.com/';

const pageWith = (overrides: Parameters<typeof buildObservation>[0]) =>
  buildObservation({ pageAddress: HOME, ...overrides });

describe('runtimeExpressionsOf', () => {
  it('lists every expression the browser should evaluate, once each', () => {
    expect(runtimeExpressionsOf([jquery, jquery])).toEqual([JQUERY_GLOBAL, "require('jquery').fn.jquery"]);
  });
});

const JQUERY_BANNER = String.raw`/\*! jQuery v([0-9][0-9.a-z_\-]+)`;

describe('contentPatternsOf', () => {
  it('lists every pattern the browser should look for in script files, with the version placeholder filled in', () => {
    expect(contentPatternsOf([jquery, broken, jquery])).toEqual([JQUERY_BANNER]);
  });
});

describe('detectComponents', () => {
  it('finds nothing on a page with no scripts', () => {
    expect(detectComponents([pageWith({})], LIBRARIES)).toEqual([]);
  });

  it('identifies a library and version from its file name', () => {
    const observation = pageWith({ scriptAddresses: ['https://example.com/assets/jquery-1.6.2.min.js?v=9'] });

    expect(detectComponents([observation], LIBRARIES)).toEqual([
      {
        name: 'jquery',
        version: '1.6.2',
        sightings: [
          { pageAddress: HOME, evidence: ['Loaded from https://example.com/assets/jquery-1.6.2.min.js?v=9'] },
        ],
      },
    ]);
  });

  it('identifies a library and version from the address it is served from', () => {
    const observation = pageWith({ scriptAddresses: ['https://cdn.example.net/ajax/libs/jquery/3.4.1/jquery.min.js'] });

    expect(detectComponents([observation], LIBRARIES)).toMatchObject([{ name: 'jquery', version: '3.4.1' }]);
  });

  it('identifies a library and version the running page reported', () => {
    const observation = pageWith({ runtimeValues: [{ expression: JQUERY_GLOBAL, value: '3.3.1' }] });

    expect(detectComponents([observation], LIBRARIES)).toEqual([
      {
        name: 'jquery',
        version: '3.3.1',
        sightings: [{ pageAddress: HOME, evidence: ['The running page reported version 3.3.1'] }],
      },
    ]);
  });

  it('identifies a library bundled into a script file from recognisable text in its code', () => {
    const observation = pageWith({
      contentMatches: [{ pattern: JQUERY_BANNER, version: '3.6.0', scriptAddress: 'https://example.com/app.3f9c.js' }],
    });

    expect(detectComponents([observation], LIBRARIES)).toEqual([
      {
        name: 'jquery',
        version: '3.6.0',
        sightings: [{ pageAddress: HOME, evidence: ['Found in the code of https://example.com/app.3f9c.js'] }],
      },
    ]);
  });

  it('ignores a content match for a pattern no library owns', () => {
    const observation = pageWith({
      contentMatches: [{ pattern: 'secret v(.*)', version: '1.0.0', scriptAddress: 'https://example.com/a.js' }],
    });

    expect(detectComponents([observation], LIBRARIES)).toEqual([]);
  });

  it('ignores a content match whose version is not a version', () => {
    const observation = pageWith({
      contentMatches: [{ pattern: JQUERY_BANNER, version: '<script>', scriptAddress: 'https://example.com/a.js' }],
    });

    expect(detectComponents([observation], LIBRARIES)).toEqual([]);
  });

  it('reports one component when several signatures agree, with all the evidence', () => {
    const observation = pageWith({
      scriptAddresses: ['https://example.com/jquery-3.3.1.js'],
      runtimeValues: [{ expression: JQUERY_GLOBAL, value: '3.3.1' }],
    });

    expect(detectComponents([observation], LIBRARIES)).toMatchObject([
      {
        version: '3.3.1',
        sightings: [
          { evidence: ['Loaded from https://example.com/jquery-3.3.1.js', 'The running page reported version 3.3.1'] },
        ],
      },
    ]);
  });

  it('reports two versions of one library as two components', () => {
    const observation = pageWith({
      scriptAddresses: ['https://example.com/jquery-1.6.2.js', 'https://example.com/jquery-3.3.1.js'],
    });

    expect(detectComponents([observation], LIBRARIES).map(({ version }) => version)).toEqual(['1.6.2', '3.3.1']);
  });

  it('lists every Scanned Page a component was seen on', () => {
    const script = { scriptAddresses: ['https://example.com/jquery-3.3.1.js'] };
    const detected = detectComponents(
      [
        pageWith(script),
        pageWith({ pageAddress: `${HOME}plain` }),
        pageWith({ ...script, pageAddress: `${HOME}about` }),
      ],
      LIBRARIES
    );

    expect(detected.map(({ sightings }) => sightings.map(({ pageAddress }) => pageAddress))).toEqual([
      [HOME, `${HOME}about`],
    ]);
  });

  it('ignores a script that matches no signature', () => {
    expect(detectComponents([pageWith({ scriptAddresses: ['https://example.com/app.3f9c.js'] })], LIBRARIES)).toEqual(
      []
    );
  });

  it.each(['<script>alert(1)</script>', '', 'three', `3.${'1'.repeat(60)}`])(
    'ignores the runtime value %j, which is not a version',
    (value) => {
      const observation = pageWith({ runtimeValues: [{ expression: JQUERY_GLOBAL, value }] });

      expect(detectComponents([observation], LIBRARIES)).toEqual([]);
    }
  );

  it('ignores a runtime value for an expression no library asked for', () => {
    const observation = pageWith({ runtimeValues: [{ expression: 'window.secret', value: '1.0.0' }] });

    expect(detectComponents([observation], LIBRARIES)).toEqual([]);
  });

  it('does not read an oversized script address', () => {
    const observation = pageWith({ scriptAddresses: [`https://example.com/${'a'.repeat(3000)}/jquery-1.6.2.js`] });

    expect(detectComponents([observation], LIBRARIES)).toEqual([]);
  });

  it('skips a signature that is not a valid pattern instead of failing the scan', () => {
    const observation = pageWith({ scriptAddresses: ['https://example.com/(unclosed/jquery-1.6.2.js'] });

    expect(detectComponents([observation], LIBRARIES)).toMatchObject([{ name: 'jquery' }]);
  });
});

describe('componentFindings', () => {
  const findingsFor = (version: string) =>
    componentFindings(
      detectComponents([pageWith({ scriptAddresses: [`https://example.com/jquery-${version}.js`] })], LIBRARIES),
      LIBRARIES
    );

  it('makes one Confirmed Finding per component, listing every Advisory that matches its version', () => {
    expect(findingsFor('1.6.2')).toMatchObject([
      {
        kind: 'component',
        component: 'jquery',
        version: '1.6.2',
        confidence: 'Confirmed',
        advisories: [{ identifiers: ['CVE-2020-11022'] }, { identifiers: ['CVE-2011-4969'] }],
      },
    ]);
  });

  it('takes the highest Severity among its Advisories', () => {
    expect(findingsFor('1.6.2')).toMatchObject([{ severity: 'High' }]);
  });

  it('lists only the Advisories whose range includes the version', () => {
    expect(findingsFor('3.4.1')).toMatchObject([{ advisories: [{ identifiers: ['CVE-2020-11022'] }] }]);
  });

  it('keeps where the component was seen', () => {
    expect(findingsFor('3.4.1')).toMatchObject([
      { sightings: [{ pageAddress: HOME, evidence: ['Loaded from https://example.com/jquery-3.4.1.js'] }] },
    ]);
  });

  it('makes no Finding for a version no Advisory covers', () => {
    expect(findingsFor('3.7.1')).toEqual([]);
  });

  describe('with what the NVD listed', () => {
    const nvdEntry = (id: string, overrides: Partial<Advisory> = {}): Advisory => ({
      summary: `Description of ${id}.`,
      severity: 'Medium',
      identifiers: [id],
      references: [`https://nvd.nist.gov/vuln/detail/${id}`],
      range: null,
      ...overrides,
    });
    const lookedUp = (version: string, ...advisories: Advisory[]): DetectedComponent => ({
      name: 'jquery',
      version,
      sightings: [],
      nvd: { status: 'found', advisories, lookedUpAt: '2026-11-28T12:00:00.000Z' },
    });

    it('reports a version that only the NVD lists Advisories for, as a Confirmed Finding', () => {
      expect(
        componentFindings([lookedUp('3.7.1', nvdEntry('CVE-2026-0001', { severity: 'Critical' }))], LIBRARIES)
      ).toEqual([
        {
          kind: 'component',
          component: 'jquery',
          version: '3.7.1',
          severity: 'Critical',
          confidence: 'Confirmed',
          advisories: [nvdEntry('CVE-2026-0001', { severity: 'Critical' })],
          sightings: [],
        },
      ]);
    });

    it('lists a CVE that both sources name once, with what the NVD adds to it', () => {
      const [finding] = componentFindings(
        [lookedUp('1.6.2', nvdEntry('CVE-2020-11022', { knownExploitedSince: '2025-01-23' }))],
        LIBRARIES
      );

      expect(finding?.advisories).toMatchObject([
        { identifiers: ['CVE-2020-11022'], knownExploitedSince: '2025-01-23', range: { below: '3.5.0' } },
        { identifiers: ['CVE-2011-4969'] },
      ]);
    });

    it('takes the highest Severity even when a less serious Advisory known to be exploited is listed first', () => {
      const [finding] = componentFindings(
        [lookedUp('1.6.2', nvdEntry('CVE-2026-0002', { severity: 'Low', knownExploitedSince: '2026-03-01' }))],
        LIBRARIES
      );

      expect([finding?.severity, finding?.advisories[0]?.identifiers]).toEqual(['High', ['CVE-2026-0002']]);
    });

    it.each([
      ['the NVD could not be asked', { status: 'unavailable' }],
      ['the scanner has no NVD name for it', { status: 'not-known' }],
    ] as const)('matches the Retire.js data alone when %s', (_case, nvd) => {
      const [finding] = componentFindings([{ name: 'jquery', version: '3.4.1', sightings: [], nvd }], LIBRARIES);

      expect(finding?.advisories).toMatchObject([{ identifiers: ['CVE-2020-11022'] }]);
    });
  });
});
