/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { readFileSync } from 'node:fs';
import * as path from 'node:path';

import { nvdCannotBeAsked as cannotBeAsked, nvdListing } from '@/lib/scanner/test-utils/nvd-lookups';
import { buildObservation, headersWith } from '@/lib/scanner/test-utils/observation-fixture';
import type { Advisory, Library } from '@/lib/scanner/types/AdvisorySet';
import type { DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { ComponentFinding } from '@/lib/scanner/types/Finding';
import type { NvdAdvisoryLookup, NvdLookup } from '@/lib/scanner/types/NvdLookup';

import { contentPatternsOf, detectComponents, matchComponents, runtimeExpressionsOf } from './detected-components';
import { NVD_PRODUCTS, NVD_REPORTED_PRODUCTS } from './nvd-names';

/**
 * Detected Components through their two steps. `detectComponents` turns
 * Observations into components, with no network. `matchComponents` asks the
 * NVD about each and reports the ones Advisories cover. Everything behind the
 * two (signatures, banners, NVD names, merging the sources) is specified here,
 * through them. The two tables of NVD names are data, and are checked as data
 * at the end.
 */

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

/** The Findings for components matched against the Retire.js data and whatever NVD answer each carries. */
const findingsOf = async (
  components: DetectedComponent[],
  libraries: Library[] = LIBRARIES
): Promise<ComponentFinding[]> => (await matchComponents(components, { libraries, lookUp: cannotBeAsked })).findings;

/** The components as they are after the NVD was asked about each. */
const componentsAfter = async (
  components: DetectedComponent[],
  lookUp: NvdAdvisoryLookup
): Promise<DetectedComponent[]> => (await matchComponents(components, { libraries: [], lookUp })).components;

/** The CPE name the NVD is asked about a component by, or null when it is not asked. */
const nameAskedBy = async ({
  name,
  version,
  identifiedFrom = 'served-code',
}: Pick<DetectedComponent, 'name' | 'version'> & Partial<Pick<DetectedComponent, 'identifiedFrom'>>): Promise<
  string | null
> => {
  const lookUp = vi.fn<NvdAdvisoryLookup>(cannotBeAsked);

  await matchComponents([{ name, version, identifiedFrom, sightings: [] }], { libraries: [], lookUp });

  return lookUp.mock.calls[0]?.[0] ?? null;
};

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
  describe('from the code the Target served', () => {
    it('finds nothing on a page with no scripts', () => {
      expect(detectComponents([pageWith({})], LIBRARIES)).toEqual([]);
    });

    it('identifies a library and version from its file name', () => {
      const observation = pageWith({ scriptAddresses: ['https://example.com/assets/jquery-1.6.2.min.js?v=9'] });

      expect(detectComponents([observation], LIBRARIES)).toEqual([
        {
          name: 'jquery',
          version: '1.6.2',
          identifiedFrom: 'served-code',
          sightings: [
            { pageAddress: HOME, evidence: ['Loaded from https://example.com/assets/jquery-1.6.2.min.js?v=9'] },
          ],
        },
      ]);
    });

    it('identifies a library and version from the address it is served from', () => {
      const observation = pageWith({
        scriptAddresses: ['https://cdn.example.net/ajax/libs/jquery/3.4.1/jquery.min.js'],
      });

      expect(detectComponents([observation], LIBRARIES)).toMatchObject([{ name: 'jquery', version: '3.4.1' }]);
    });

    it('identifies a library and version the running page reported', () => {
      const observation = pageWith({ runtimeValues: [{ expression: JQUERY_GLOBAL, value: '3.3.1' }] });

      expect(detectComponents([observation], LIBRARIES)).toEqual([
        {
          name: 'jquery',
          version: '3.3.1',
          identifiedFrom: 'served-code',
          sightings: [{ pageAddress: HOME, evidence: ['The running page reported version 3.3.1'] }],
        },
      ]);
    });

    it('identifies a library bundled into a script file from recognisable text in its code', () => {
      const observation = pageWith({
        contentMatches: [
          { pattern: JQUERY_BANNER, version: '3.6.0', scriptAddress: 'https://example.com/app.3f9c.js' },
        ],
      });

      expect(detectComponents([observation], LIBRARIES)).toEqual([
        {
          name: 'jquery',
          version: '3.6.0',
          identifiedFrom: 'served-code',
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
            {
              evidence: ['Loaded from https://example.com/jquery-3.3.1.js', 'The running page reported version 3.3.1'],
            },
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

  describe('from a version the Target reported about itself', () => {
    const reportedIn = (headers: Record<string, string>, pageAddress = HOME): DetectedComponent[] =>
      detectComponents([buildObservation({ pageAddress, headers: headersWith(headers) })], []);

    it('finds nothing when no header gives a version', () => {
      expect(reportedIn({ Server: 'cloudflare', 'X-Powered-By': 'Express' })).toEqual([]);
    });

    it('reads the product and version from a Server banner, and records that the Target reported them', () => {
      expect(reportedIn({ Server: 'nginx/1.18.0' })).toEqual([
        {
          name: 'nginx',
          version: '1.18.0',
          identifiedFrom: 'self-report',
          sightings: [{ pageAddress: HOME, evidence: ['Server: nginx/1.18.0'] }],
        },
      ]);
    });

    it('notes the distribution a banner names, since distributions patch without changing the version', () => {
      expect(reportedIn({ Server: 'Apache/2.4.41 (Ubuntu)' })).toMatchObject([
        { name: 'Apache HTTP Server', version: '2.4.41', distribution: 'Ubuntu' },
      ]);
    });

    it('reads every product a banner lists', () => {
      const reported = reportedIn({ Server: 'Apache/2.4.41 (Debian) OpenSSL/1.1.1f PHP/7.4.3' });

      expect(reported.map(({ name, version }) => `${name} ${version}`)).toEqual([
        'Apache HTTP Server 2.4.41',
        'OpenSSL 1.1.1f',
        'PHP 7.4.3',
      ]);
    });

    it.each([
      ['Server', 'Microsoft-IIS/10.0', 'Microsoft IIS'],
      ['X-Powered-By', 'PHP/8.1.2', 'PHP'],
      ['Server', 'openresty/1.21.4.1', 'OpenResty'],
    ])('recognises %s: %s as %s', (header, value, name) => {
      expect(reportedIn({ [header]: value })).toMatchObject([{ name }]);
    });

    it('keeps a product it knows no other name for, as the banner wrote it', () => {
      expect(reportedIn({ Server: 'SimpleHTTP/0.6' })).toMatchObject([{ name: 'SimpleHTTP', version: '0.6' }]);
    });

    it('reports one product and version once, listing every Scanned Page that showed it', () => {
      const reported = detectComponents(
        [
          buildObservation({ pageAddress: HOME, headers: headersWith({ Server: 'nginx/1.18.0' }) }),
          buildObservation({ pageAddress: `${HOME}about`, headers: headersWith({ Server: 'nginx/1.18.0' }) }),
        ],
        []
      );

      expect(reported.map(({ sightings }) => sightings.map(({ pageAddress }) => pageAddress))).toEqual([
        [HOME, `${HOME}about`],
      ]);
    });

    it('reads only the version out of text that goes on after it', () => {
      expect(reportedIn({ Server: 'nginx/1.18.0:*:evil' })).toMatchObject([{ version: '1.18.0' }]);
    });

    it('does not take a dot that ends a sentence as part of the version', () => {
      expect(reportedIn({ Server: 'Powered by nginx/1.18.0.' })).toMatchObject([{ version: '1.18.0' }]);
    });

    it('ignores an absurdly long banner', () => {
      expect(reportedIn({ Server: `nginx/1.18.0 ${'x'.repeat(600)}` })).toEqual([]);
    });
  });

  it('lists components of both kinds, each recording how it was identified', () => {
    const page = buildObservation({
      pageAddress: HOME,
      headers: headersWith({ Server: 'nginx/1.18.0' }),
      scriptAddresses: ['https://example.com/jquery-3.4.1.js'],
    });

    expect(detectComponents([page], LIBRARIES).map(({ name, identifiedFrom }) => [name, identifiedFrom])).toEqual([
      ['jquery', 'served-code'],
      ['nginx', 'self-report'],
    ]);
  });
});

const JQUERY_CPE = 'cpe:2.3:a:jquery:jquery:1.12.4:*:*:*:*:*:*:*';
const LODASH_CPE = 'cpe:2.3:a:lodash:lodash:4.17.15:*:*:*:*:*:*:*';

const SIGHTINGS = [
  { pageAddress: 'https://example.com/', evidence: ['Loaded from https://example.com/jquery-1.12.4.js'] },
];

const component = (name: string, version: string): DetectedComponent => ({
  name,
  version,
  identifiedFrom: 'served-code',
  sightings: SIGHTINGS,
});

const entry: Advisory = {
  summary: 'Description of CVE-2020-11023.',
  severity: 'Medium',
  identifiers: ['CVE-2020-11023'],
  references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11023'],
  range: null,
  knownExploitedSince: '2025-01-23',
};

const FOUND: NvdLookup = { status: 'found', advisories: [entry], lookedUpAt: '2026-11-28T12:00:00.000Z' };

describe('matchComponents', () => {
  describe('asking the NVD about each Detected Component', () => {
    it('asks the NVD about each Detected Component by the name the NVD files it under', async () => {
      const lookUp = vi.fn<NvdAdvisoryLookup>(() => Promise.resolve(FOUND));

      await componentsAfter([component('jquery', '1.12.4'), component('lodash', '4.17.15')], lookUp);

      expect(lookUp.mock.calls).toEqual([[JQUERY_CPE], [LODASH_CPE]]);
    });

    it('records the answer on the component, keeping everything else about it', async () => {
      await expect(componentsAfter([component('jquery', '1.12.4')], () => Promise.resolve(FOUND))).resolves.toEqual([
        { name: 'jquery', version: '1.12.4', identifiedFrom: 'served-code', sightings: SIGHTINGS, nvd: FOUND },
      ]);
    });

    it('does not ask about a component it has no NVD name for, and records that', async () => {
      const lookUp = vi.fn<NvdAdvisoryLookup>(() => Promise.resolve(FOUND));
      const [looked] = await componentsAfter([component('sessvars', '1.0')], lookUp);

      expect([lookUp.mock.calls.length, looked?.nvd]).toEqual([0, { status: 'not-known' }]);
    });

    it('records an answer the NVD could not give', async () => {
      const [looked] = await componentsAfter([component('jquery', '1.12.4')], () =>
        Promise.resolve({ status: 'unavailable' })
      );

      expect(looked?.nvd).toEqual({ status: 'unavailable' });
    });

    describe('about components already looked up, as a re-check asks', () => {
      const EARLIER: NvdLookup = { status: 'found', advisories: [], lookedUpAt: '2026-11-14T12:00:00.000Z' };
      const lookedUp = (nvd: DetectedComponent['nvd']): DetectedComponent => ({
        ...component('jquery', '1.12.4'),
        nvd,
      });

      it('replaces the earlier answer with the new one', async () => {
        const [looked] = await componentsAfter([lookedUp(EARLIER)], () => Promise.resolve(FOUND));

        expect(looked?.nvd).toEqual(FOUND);
      });

      it('keeps the earlier answer, with its own date, when the NVD cannot be asked now', async () => {
        const [looked] = await componentsAfter([lookedUp(EARLIER)], () => Promise.resolve({ status: 'unavailable' }));

        expect(looked?.nvd).toEqual(EARLIER);
      });

      it('asks about a component that had no NVD name when it was scanned, once it has one', async () => {
        const [looked] = await componentsAfter([lookedUp({ status: 'not-known' })], () => Promise.resolve(FOUND));

        expect(looked?.nvd).toEqual(FOUND);
      });

      it('drops an earlier answer once the scanner no longer has an NVD name for the component', async () => {
        const [looked] = await componentsAfter([{ ...lookedUp(EARLIER), name: 'sessvars' }], () =>
          Promise.resolve(FOUND)
        );

        expect(looked?.nvd).toEqual({ status: 'not-known' });
      });
    });

    it('does not alter the components it was given', async () => {
      const given = [component('jquery', '1.12.4')];
      const before = structuredClone(given);

      await componentsAfter(given, () => Promise.resolve(FOUND));

      expect(given).toEqual(before);
    });
  });

  describe('naming a component identified from served code the way the NVD files it', () => {
    it('names a Detected Component the way the NVD files it, with its version', async () => {
      expect(await nameAskedBy({ name: 'jquery', version: '3.4.1' })).toBe(
        'cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*'
      );
    });

    it('uses the vendor and product the NVD files it under, not the Retire.js name', async () => {
      expect(await nameAskedBy({ name: 'moment.js', version: '2.24.0' })).toBe(
        'cpe:2.3:a:momentjs:moment:2.24.0:*:*:*:*:*:*:*'
      );
    });

    it('has no name for software the scanner does not know an NVD name for', async () => {
      expect(await nameAskedBy({ name: 'sessvars', version: '1.0' })).toBeNull();
    });

    it.each(['jquery-ui-dialog', 'jquery-ui-tooltip', 'react-dom'])(
      'has none for %s, a part of a product the NVD files as a whole',
      async (name) => {
        expect(await nameAskedBy({ name, version: '1.12.1' })).toBeNull();
      }
    );

    it.each(['3.0.0-rc1', '1.12.4-aem', '2.2.0+build.5', '1..2', '1.2.', '.1.2', ''])(
      'has none for version %j, which a plain NVD name cannot hold',
      async (version) => {
        expect(await nameAskedBy({ name: 'jquery', version })).toBeNull();
      }
    );

    it('has none for an implausibly long version', async () => {
      expect(
        await nameAskedBy({ name: 'jquery', version: Array.from({ length: 20 }, () => '1').join('.') })
      ).toBeNull();
    });
  });

  describe('naming a component the Target reported about itself the way the NVD files it', () => {
    const reported = (name: string, version: string): DetectedComponent => ({
      name,
      version,
      identifiedFrom: 'self-report',
      sightings: [],
    });
    it.each([
      ['nginx', '1.18.0', 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*'],
      ['Apache HTTP Server', '2.4.41', 'cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*'],
      ['Microsoft IIS', '10.0', 'cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*'],
      ['PHP', '8.1.2', 'cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*'],
      ['OpenResty', '1.21.4.1', 'cpe:2.3:a:openresty:openresty:1.21.4.1:*:*:*:*:*:*:*'],
      // A server's version may end in one letter, which a library's may not.
      ['OpenSSL', '1.1.1f', 'cpe:2.3:a:openssl:openssl:1.1.1f:*:*:*:*:*:*:*'],
    ])('asks about %s %s as %s', async (name, version, cpeName) => {
      expect(await nameAskedBy(reported(name, version))).toBe(cpeName);
    });

    // The name a banner's product is given and the name the NVD is asked by are kept in two places.
    it.each(['Apache', 'nginx', 'openresty', 'Microsoft-IIS', 'PHP', 'OpenSSL', 'Python'])(
      'has an NVD name for %s, as every product it knows by name must',
      async (product) => {
        const [component] = detectComponents(
          [buildObservation({ pageAddress: HOME, headers: headersWith({ Server: `${product}/1.2.3` }) })],
          []
        );

        expect(component === undefined ? null : await nameAskedBy(component)).toMatch(
          /^cpe:2\.3:a:[a-z0-9_.:-]+:1\.2\.3:/
        );
      }
    );

    it('does not ask about a product it has no NVD name for, and records that', async () => {
      const lookUp = vi.fn<NvdAdvisoryLookup>(cannotBeAsked);
      const [looked] = await componentsAfter([reported('SimpleHTTP', '0.6')], lookUp);

      expect([looked?.nvd, lookUp.mock.calls.length]).toEqual([{ status: 'not-known' }, 0]);
    });

    // A saved result is read back from a file, so a version in it is no more trusted than one from a Target.
    it.each(['1.18.0:*:evil', '1..2', '1.1.1fg', '1.1f.1', ''])(
      'has no name for version %j, which a plain NVD name cannot hold',
      async (version) => {
        expect(await nameAskedBy(reported('nginx', version))).toBeNull();
      }
    );

    it('does not take a server product’s NVD name for a library that happens to share its name', async () => {
      expect(await nameAskedBy({ name: 'nginx', version: '1.18.0' })).toBeNull();
    });

    it('does not take a library’s NVD name for a product the Target reported under the same name', async () => {
      expect(await nameAskedBy(reported('jquery', '3.4.1'))).toBeNull();
    });
  });

  describe('reporting a component identified from served code', () => {
    const findingsFor = (version: string): Promise<ComponentFinding[]> =>
      findingsOf(
        detectComponents([pageWith({ scriptAddresses: [`https://example.com/jquery-${version}.js`] })], LIBRARIES)
      );

    it('makes one Confirmed Finding per component, listing every Advisory that matches its version', async () => {
      expect(await findingsFor('1.6.2')).toMatchObject([
        {
          kind: 'component',
          component: 'jquery',
          version: '1.6.2',
          confidence: 'Confirmed',
          advisories: [{ identifiers: ['CVE-2020-11022'] }, { identifiers: ['CVE-2011-4969'] }],
        },
      ]);
    });

    it('takes the highest Severity among its Advisories', async () => {
      expect(await findingsFor('1.6.2')).toMatchObject([{ severity: 'High' }]);
    });

    it('lists only the Advisories whose range includes the version', async () => {
      expect(await findingsFor('3.4.1')).toMatchObject([{ advisories: [{ identifiers: ['CVE-2020-11022'] }] }]);
    });

    it('keeps where the component was seen', async () => {
      expect(await findingsFor('3.4.1')).toMatchObject([
        { sightings: [{ pageAddress: HOME, evidence: ['Loaded from https://example.com/jquery-3.4.1.js'] }] },
      ]);
    });

    it('makes no Finding for a version no Advisory covers', async () => {
      expect(await findingsFor('3.7.1')).toEqual([]);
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
        identifiedFrom: 'served-code',
        sightings: [],
        nvd: { status: 'found', advisories, lookedUpAt: '2026-11-28T12:00:00.000Z' },
      });

      it('reports a version that only the NVD lists Advisories for, as a Confirmed Finding', async () => {
        expect(await findingsOf([lookedUp('3.7.1', nvdEntry('CVE-2026-0001', { severity: 'Critical' }))])).toEqual([
          {
            kind: 'component',
            component: 'jquery',
            version: '3.7.1',
            identifiedFrom: 'served-code',
            severity: 'Critical',
            confidence: 'Confirmed',
            advisories: [nvdEntry('CVE-2026-0001', { severity: 'Critical' })],
            sightings: [],
          },
        ]);
      });

      it('lists a CVE that both sources name once, with what the NVD adds to it', async () => {
        const [finding] = await findingsOf([
          lookedUp('1.6.2', nvdEntry('CVE-2020-11022', { knownExploitedSince: '2025-01-23' })),
        ]);

        expect(finding?.advisories).toMatchObject([
          { identifiers: ['CVE-2020-11022'], knownExploitedSince: '2025-01-23', range: { below: '3.5.0' } },
          { identifiers: ['CVE-2011-4969'] },
        ]);
      });

      it('takes the highest Severity even when a less serious Advisory known to be exploited is listed first', async () => {
        const [finding] = await findingsOf([
          lookedUp('1.6.2', nvdEntry('CVE-2026-0002', { severity: 'Low', knownExploitedSince: '2026-03-01' })),
        ]);

        expect([finding?.severity, finding?.advisories[0]?.identifiers]).toEqual(['High', ['CVE-2026-0002']]);
      });

      it.each([
        ['the NVD could not be asked', { status: 'unavailable' }],
        ['the scanner has no NVD name for it', { status: 'not-known' }],
      ] as const)('matches the Retire.js data alone when %s', async (_case, nvd) => {
        const [finding] = await findingsOf([
          { name: 'jquery', version: '3.4.1', identifiedFrom: 'served-code', sightings: [], nvd },
        ]);

        expect(finding?.advisories).toMatchObject([{ identifiers: ['CVE-2020-11022'] }]);
      });
    });
  });

  describe('reporting a component the Target reported about itself', () => {
    const LOOKED_UP_AT = '2026-11-28T12:00:00.000Z';
    const nginx: DetectedComponent = {
      name: 'nginx',
      version: '1.18.0',
      identifiedFrom: 'self-report',
      sightings: [{ pageAddress: HOME, evidence: ['Server: nginx/1.18.0'] }],
    };
    const listing = nvdListing(LOOKED_UP_AT);
    const reportedFindings = async (
      component: DetectedComponent,
      lookUp: NvdAdvisoryLookup,
      libraries: Library[] = []
    ): Promise<ComponentFinding[]> => (await matchComponents([component], { libraries, lookUp })).findings;

    it('makes an Unconfirmed Finding, because it rests on what the Target said about itself', async () => {
      expect(await reportedFindings(nginx, listing(entry))).toEqual([
        {
          kind: 'component',
          component: 'nginx',
          version: '1.18.0',
          identifiedFrom: 'self-report',
          severity: entry.severity,
          confidence: 'Unconfirmed',
          advisories: [entry],
          sightings: nginx.sightings,
        },
      ]);
    });

    it('carries the distribution the banner named into the Finding, for the Report to caution about', async () => {
      const onUbuntu = { ...nginx, distribution: 'Ubuntu' };

      expect(await reportedFindings(onUbuntu, listing(entry))).toMatchObject([{ distribution: 'Ubuntu' }]);
    });

    it('takes the highest Severity among the Advisories the NVD lists', async () => {
      const serious = { ...entry, identifiers: ['CVE-2026-0009'], severity: 'Critical' as const };

      expect(await reportedFindings(nginx, listing(entry, serious))).toMatchObject([{ severity: 'Critical' }]);
    });

    it('lists an Advisory known to be exploited first, even above a more serious one', async () => {
      const serious: Advisory = {
        summary: 'Description of CVE-2026-0007.',
        severity: 'Critical',
        identifiers: ['CVE-2026-0007'],
        references: [],
        range: null,
      };
      const [finding] = await reportedFindings(nginx, listing(serious, entry));

      expect(finding?.advisories.map(({ identifiers }) => identifiers)).toEqual([entry.identifiers, ['CVE-2026-0007']]);
    });

    it('makes no Finding when the NVD lists no Advisories for it', async () => {
      expect(await reportedFindings(nginx, listing())).toEqual([]);
    });

    it('makes no Finding when the NVD cannot be asked', async () => {
      expect(await reportedFindings(nginx, cannotBeAsked)).toEqual([]);
    });

    it('is never matched against the Retire.js data, which is about libraries', async () => {
      const namesake: Library = { ...jquery, name: 'nginx', advisories: [{ ...entry, range: { below: '9.0.0' } }] };

      expect(await reportedFindings(nginx, cannotBeAsked, [namesake])).toEqual([]);
    });

    it('keeps the Finding the scan made when a re-check cannot ask the NVD now', async () => {
      const lookedUpAtScan: DetectedComponent = {
        ...nginx,
        nvd: { status: 'found', advisories: [entry], lookedUpAt: LOOKED_UP_AT },
      };

      expect(await reportedFindings(lookedUpAtScan, cannotBeAsked)).toMatchObject([
        { component: 'nginx', confidence: 'Unconfirmed', advisories: [entry] },
      ]);
    });
  });
});

/** As the Retire.js data gives it: a short summary, sometimes a GitHub id beside the CVE, and the range it covers. */
const fromRetire = (overrides: Partial<Advisory> = {}): Advisory => ({
  summary: 'Regex in its jQuery.htmlPrefilter sometimes may introduce XSS',
  severity: 'Medium',
  identifiers: ['CVE-2020-11022', 'GHSA-gxr4-xjj5-5px2'],
  references: ['https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2'],
  range: { atOrAbove: '1.2.0', below: '3.5.0' },
  ...overrides,
});

/** As the NVD gives it: the CVE's own description and identifier, a link to its page, and no range. */
const fromNvd = (id: string, overrides: Partial<Advisory> = {}): Advisory => ({
  summary: `Description of ${id}.`,
  severity: 'Medium',
  identifiers: [id],
  references: [`https://nvd.nist.gov/vuln/detail/${id}`],
  range: null,
  ...overrides,
});

const identifiersOf = (advisories: Advisory[]): string[][] => advisories.map(({ identifiers }) => identifiers);

/**
 * The Advisories reported for one component when the Retire.js data gives the
 * first list for its version and the NVD answers with the second.
 */
const mergedFor = async (fromRetireData: Advisory[], fromNvdAnswer: Advisory[]): Promise<Advisory[]> => {
  const library: Library = { ...jquery, advisories: fromRetireData };
  const { findings } = await matchComponents(
    [{ name: 'jquery', version: '3.4.1', identifiedFrom: 'served-code', sightings: [] }],
    {
      libraries: [library],
      lookUp: () =>
        Promise.resolve({ status: 'found', advisories: fromNvdAnswer, lookedUpAt: '2026-11-28T12:00:00.000Z' }),
    }
  );

  return findings[0]?.advisories ?? [];
};

describe('listing the Advisories the two sources give for one component', () => {
  it('keeps every Retire.js Advisory when the NVD lists none', async () => {
    const advisories = [fromRetire(), fromRetire({ identifiers: ['CVE-2019-11358'] })];

    expect(await mergedFor(advisories, [])).toEqual(advisories);
  });

  it('adds an NVD entry for a CVE the Retire.js data does not name, as the NVD gave it', async () => {
    const newer = fromNvd('CVE-2026-0001');

    expect(await mergedFor([fromRetire()], [newer])).toEqual([fromRetire(), newer]);
  });

  it('lists a CVE that both name once, keeping the Retire.js summary, Severity and affected range', async () => {
    const [merged, ...rest] = await mergedFor([fromRetire()], [fromNvd('CVE-2020-11022', { severity: 'High' })]);

    expect([merged, rest]).toEqual([
      expect.objectContaining({
        summary: 'Regex in its jQuery.htmlPrefilter sometimes may introduce XSS',
        severity: 'Medium',
        identifiers: ['CVE-2020-11022', 'GHSA-gxr4-xjj5-5px2'],
        range: { atOrAbove: '1.2.0', below: '3.5.0' },
      }),
      [],
    ]);
  });

  it('recognises the same CVE whichever of its identifiers the Retire.js data lists first', async () => {
    const merged = await mergedFor(
      [fromRetire({ identifiers: ['GHSA-jpcq-cgw6-v4j6', 'CVE-2020-11023'] })],
      [fromNvd('CVE-2020-11023')]
    );

    expect(identifiersOf(merged)).toEqual([['GHSA-jpcq-cgw6-v4j6', 'CVE-2020-11023']]);
  });

  it('gives that Advisory the date the NVD says CISA listed it as exploited', async () => {
    const [merged] = await mergedFor(
      [fromRetire({ identifiers: ['CVE-2020-11023'] })],
      [fromNvd('CVE-2020-11023', { knownExploitedSince: '2025-01-23' })]
    );

    expect(merged?.knownExploitedSince).toBe('2025-01-23');
  });

  it('adds the link to the NVD’s page to that Advisory', async () => {
    const [merged] = await mergedFor([fromRetire()], [fromNvd('CVE-2020-11022')]);

    expect(merged?.references).toEqual([
      'https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2',
      'https://nvd.nist.gov/vuln/detail/CVE-2020-11022',
    ]);
  });

  it('does not list a link twice when the Retire.js data already gives the NVD’s', async () => {
    const retire = fromRetire({ references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11022'] });
    const [merged] = await mergedFor([retire], [fromNvd('CVE-2020-11022')]);

    expect(merged?.references).toEqual(['https://nvd.nist.gov/vuln/detail/CVE-2020-11022']);
  });

  it('leaves a Retire.js Advisory the NVD does not name as it was', async () => {
    const merged = await mergedFor([fromRetire()], [fromNvd('CVE-2026-0001', { knownExploitedSince: '2026-02-01' })]);

    expect(merged.find(({ identifiers }) => identifiers.includes('CVE-2020-11022'))).toEqual(fromRetire());
  });

  it('lists Advisories known to be exploited first, then the most serious', async () => {
    const merged = await mergedFor(
      [fromRetire({ identifiers: ['CVE-2020-0001'], severity: 'High' })],
      [
        fromNvd('CVE-2020-0002', { severity: 'Critical' }),
        fromNvd('CVE-2020-0003', { severity: 'Low', knownExploitedSince: '2024-05-01' }),
        fromNvd('CVE-2020-0004', { severity: 'Critical' }),
      ]
    );

    expect(identifiersOf(merged)).toEqual([['CVE-2020-0003'], ['CVE-2020-0002'], ['CVE-2020-0004'], ['CVE-2020-0001']]);
  });

  it('does not alter the Advisories it was given', async () => {
    const retire = [fromRetire()];
    const nvd = [fromNvd('CVE-2020-11022', { knownExploitedSince: '2025-01-23' })];
    const before = structuredClone([retire, nvd]);

    await mergedFor(retire, nvd);

    expect([retire, nvd]).toEqual(before);
  });
});

/** The names the vendored Retire.js data detects software by. */
const retireNames = (): string[] =>
  Object.keys(
    (
      JSON.parse(readFileSync(path.join(process.cwd(), 'data', 'advisories', 'retire-js-repository.json'), 'utf8')) as {
        advisories: Record<string, unknown>;
      }
    ).advisories
  );

describe('the names the NVD files software under', () => {
  it('names only software the Retire.js data detects, by the name it detects it by', () => {
    const detected = new Set(retireNames());

    expect([...NVD_PRODUCTS.keys()].filter((name) => !detected.has(name))).toEqual([]);
  });

  it('gives each a plain vendor and product, which is all the NVD lookup will send', () => {
    expect(
      [...NVD_PRODUCTS.values(), ...NVD_REPORTED_PRODUCTS.values()].filter(
        (product) => !/^[a-z0-9_.-]+:[a-z0-9_.-]+$/.test(product)
      )
    ).toEqual([]);
  });
});
