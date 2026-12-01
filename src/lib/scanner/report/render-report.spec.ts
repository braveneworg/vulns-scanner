/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { ComponentNvdLookup, DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { ComponentFinding, WeaknessFinding } from '@/lib/scanner/types/Finding';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { renderReport } from './render-report';

const buildFinding = (overrides: Partial<WeaknessFinding> = {}): WeaknessFinding => ({
  kind: 'weakness',
  checkId: 'missing-referrer-policy',
  area: 'Headers',
  title: 'Missing Referrer-Policy',
  severity: 'Low',
  confidence: 'Confirmed',
  explanation: 'The page sets no Referrer-Policy.',
  remediation: 'Send a Referrer-Policy header.',
  sightings: [{ pageAddress: 'https://example.com/', evidence: [] }],
  ...overrides,
});

const buildResult = (overrides: Partial<ScanResult> = {}): ScanResult => ({
  enteredAddress: 'example.com',
  target: 'https://www.example.com',
  outcome: 'Complete',
  outcomeDetail: null,
  startedAt: '2026-11-14T10:00:00.000Z',
  finishedAt: '2026-11-14T10:00:05.000Z',
  scannedPages: [{ address: 'https://www.example.com/' }],
  findings: [],
  pageBudget: 25,
  pagesAskedToAvoid: 0,
  pagesNotLoaded: 0,
  robotsFile: 'missing',
  advisorySource: 'Retire.js repository',
  advisoriesAsOf: '2026-11-11T21:21:53Z',
  advisoriesRecheckedAt: null,
  unexaminedScriptCount: 0,
  detectedComponents: [],
  checksPerformed: ['Missing Referrer-Policy', 'No Content-Security-Policy'],
  ...overrides,
});

/** The Report with tags removed and whitespace collapsed, for assertions about wording. */
const textOf = (result: ScanResult): string =>
  renderReport(result)
    .replace(/<style>[^]*?<\/style>/, ' ')
    .replaceAll(/<[^>]+>/g, ' ')
    .replaceAll(/\s+/g, ' ');

/** The wording of the Coverage Statement alone. */
const coverageOf = (result: ScanResult): string => textOf(result).split('Coverage Statement').at(-1) ?? '';

describe('renderReport', () => {
  describe('as a self-contained document', () => {
    const html = renderReport(buildResult({ findings: [buildFinding()] }));

    it('is a complete HTML document', () => {
      expect(html).toMatch(/^<!doctype html>/i);
    });

    it.each(['<script', '<link', '<img', '<iframe', ' src=', ' href=', 'url(', '@import'])(
      'contains nothing that could load a resource or run code: %s',
      (fragment) => {
        expect(html.toLowerCase()).not.toContain(fragment);
      }
    );

    it('forbids the browser from loading anything or running scripts', () => {
      expect(html).toContain(
        `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`
      );
    });
  });

  describe('heading', () => {
    it('shows the Entered Address', () => {
      expect(textOf(buildResult())).toContain('Entered Address example.com');
    });

    it('shows the Target it led to', () => {
      expect(textOf(buildResult())).toContain('Target https://www.example.com');
    });

    it('shows when the scan ran', () => {
      expect(textOf(buildResult())).toContain('2026-11-14 10:00 UTC');
    });
  });

  describe('Findings', () => {
    const findings = [
      buildFinding({ title: 'Low one', severity: 'Low' }),
      buildFinding({ title: 'Medium unconfirmed', severity: 'Medium', confidence: 'Unconfirmed' }),
      buildFinding({ title: 'Critical one', severity: 'Critical' }),
      buildFinding({ title: 'Medium confirmed', severity: 'Medium' }),
    ];

    it('opens with a count for every Severity', () => {
      expect(textOf(buildResult({ findings }))).toContain('1 Critical 0 High 2 Medium 1 Low 0 Informational');
    });

    it('lists Findings by Severity, Confirmed ahead of Unconfirmed', () => {
      const text = textOf(buildResult({ findings }));
      const positions = ['Critical one', 'Medium confirmed', 'Medium unconfirmed', 'Low one'].map((title) =>
        text.lastIndexOf(title)
      );

      expect(positions).toEqual(positions.toSorted((first, second) => first - second));
    });

    it('shows a Finding’s explanation, remediation, pages and evidence', () => {
      const text = textOf(
        buildResult({
          findings: [
            buildFinding({ sightings: [{ pageAddress: 'https://example.com/a', evidence: ['Server: nginx/1.18.0'] }] }),
          ],
        })
      );

      expect(text).toEqual(
        expect.stringMatching(
          /The page sets no Referrer-Policy\..*Send a Referrer-Policy header\..*https:\/\/example\.com\/a.*Server: nginx\/1\.18\.0/
        )
      );
    });

    it('gives no overall grade', () => {
      expect(textOf(buildResult({ findings }))).not.toMatch(/grade|score/i);
    });

    it('says a Complete scan found nothing, and that this is not a clean bill of health', () => {
      expect(textOf(buildResult())).toEqual(expect.stringMatching(/No Findings\..*does not mean the Target is safe/));
    });

    it('does not let one page stand for the Target when robots.txt could not be read', () => {
      expect(textOf(buildResult({ robotsFile: 'unavailable' }))).toContain(
        'No Findings on the entry page, the only page examined: the Target’s robots.txt could not be read, so no links were followed.'
      );
    });

    it('still says that finding nothing on that one page is not a clean bill of health', () => {
      expect(textOf(buildResult({ robotsFile: 'unavailable' }))).toMatch(
        /only page examined.*does not mean the Target is safe/
      );
    });
  });

  describe('a Detected Component with Advisories', () => {
    const component: ComponentFinding = {
      kind: 'component',
      component: 'jquery',
      version: '1.6.2',
      identifiedFrom: 'served-code',
      severity: 'High',
      confidence: 'Confirmed',
      advisories: [
        {
          summary: 'Regex in its jQuery.htmlPrefilter sometimes may introduce XSS',
          severity: 'High',
          identifiers: ['CVE-2020-11022', 'GHSA-gxr4-xjj5-5px2'],
          references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11022'],
          range: { atOrAbove: '1.2.0', below: '3.5.0' },
        },
        {
          summary: 'XSS with location.hash',
          severity: 'Medium',
          identifiers: ['CVE-2011-4969'],
          references: [],
          range: { below: '1.6.3' },
        },
      ],
      sightings: [
        { pageAddress: 'https://example.com/', evidence: ['Loaded from https://example.com/jquery-1.6.2.js'] },
      ],
    };
    const text = textOf(buildResult({ findings: [component, buildFinding()] }));

    it('is headed by the component and its version', () => {
      expect(text).toContain('jquery 1.6.2 High Confirmed Component');
    });

    it('is counted once, at its highest Severity, however many Advisories it has', () => {
      expect(text).toContain('0 Critical 1 High 0 Medium 1 Low 0 Informational');
    });

    it('says how many Advisories match', () => {
      expect(text).toContain('2 published Advisories cover this version of jquery.');
    });

    it('lists each Advisory with its Severity, identifiers and the version that fixes it', () => {
      expect(text).toEqual(
        expect.stringMatching(
          /High Regex in its jQuery\.htmlPrefilter.*CVE-2020-11022, GHSA-gxr4-xjj5-5px2.*Fixed in 3\.5\.0.*Medium XSS with location\.hash.*CVE-2011-4969.*Fixed in 1\.6\.3/
        )
      );
    });

    it('shows where to read more', () => {
      expect(text).toContain('https://nvd.nist.gov/vuln/detail/CVE-2020-11022');
    });

    it('recommends the version that clears every listed Advisory', () => {
      expect(text).toContain('What to do: Update jquery to 3.5.0 or later.');
    });

    it('shows where the component was seen', () => {
      expect(text).toEqual(expect.stringMatching(/Seen on.*Loaded from https:\/\/example\.com\/jquery-1\.6\.2\.js/));
    });

    it('uses the singular for one Advisory', () => {
      const single = { ...component, advisories: component.advisories.slice(0, 1) };

      expect(textOf(buildResult({ findings: [single] }))).toContain('1 published Advisory covers this version');
    });

    it('escapes everything about it', () => {
      const hostile = { ...component, component: '<b>x</b>', version: '<i>1</i>' };

      expect(renderReport(buildResult({ findings: [hostile] }))).not.toMatch(/<b>|<i>/);
    });

    describe('with an Advisory that does not say which version fixed it', () => {
      const fromNvd = {
        summary: 'Description of CVE-2026-0001.',
        severity: 'Critical' as const,
        identifiers: ['CVE-2026-0001'],
        references: ['https://nvd.nist.gov/vuln/detail/CVE-2026-0001'],
        range: null,
      };
      const UNKNOWN_FIX =
        'What to do: Update jquery to a version that no listed Advisory covers. Where an Advisory does not say which version fixed it, read it before choosing one.';

      it('names no version to update to, because that version may still be affected', () => {
        const mixed = { ...component, advisories: [fromNvd, ...component.advisories] };

        expect(textOf(buildResult({ findings: [mixed] }))).toContain(UNKNOWN_FIX);
      });

      it('still says what to do when no Advisory says which version fixed it', () => {
        const nvdOnly = { ...component, advisories: [fromNvd] };

        expect(textOf(buildResult({ findings: [nvdOnly] }))).toContain(UNKNOWN_FIX);
      });
    });
  });

  describe('a component the Target reported about itself', () => {
    const nvd = (id: string, severity: 'Critical' | 'High', knownExploitedSince?: string) => ({
      summary: `Description of ${id}.`,
      severity,
      identifiers: [id],
      references: [`https://nvd.nist.gov/vuln/detail/${id}`],
      range: null,
      ...(knownExploitedSince === undefined ? {} : { knownExploitedSince }),
    });
    const apache: ComponentFinding = {
      kind: 'component',
      component: 'Apache HTTP Server',
      version: '2.4.41',
      identifiedFrom: 'self-report',
      severity: 'Critical',
      confidence: 'Unconfirmed',
      advisories: [nvd('CVE-2021-41773', 'High', '2021-11-03'), nvd('CVE-2021-44790', 'Critical')],
      sightings: [{ pageAddress: 'https://example.com/', evidence: ['Server: Apache/2.4.41 (Ubuntu)'] }],
    };
    const onUbuntu: ComponentFinding = { ...apache, distribution: 'Ubuntu' };
    const text = textOf(buildResult({ findings: [onUbuntu] }));

    it('is labelled Unconfirmed', () => {
      expect(text).toContain('Apache HTTP Server 2.4.41 Critical Unconfirmed Component');
    });

    it('explains in plain words why it is Unconfirmed', () => {
      expect(text).toContain(
        'This rests on a version the Target reported about itself in a response header. The scan did not see the software: the version may be patched, incomplete or false, and many Advisories apply only when a particular module is enabled.'
      );
    });

    it('adds the distribution caveat when the banner names one', () => {
      expect(text).toContain(
        'The banner names Ubuntu. Distributions fix vulnerabilities in the software they ship without changing this version number, so some or all of these may already be fixed.'
      );
    });

    it('leaves the distribution caveat out when the banner names none', () => {
      expect(textOf(buildResult({ findings: [apache] }))).not.toContain('Distributions fix vulnerabilities');
    });

    it('lists an Advisory known to be exploited first, and says so', () => {
      expect(text).toEqual(
        expect.stringMatching(/CVE-2021-41773.*Known to be exploited since 2021-11-03.*CVE-2021-44790/)
      );
    });

    // A result saved before where a reported component was seen was kept with it has none to show.
    it('leaves out where it was seen when that was not saved', () => {
      expect(textOf(buildResult({ findings: [{ ...apache, sightings: [] }] }))).not.toContain('Seen on');
    });

    it('uses the singular for one Advisory', () => {
      const one = { ...apache, advisories: apache.advisories.slice(0, 1) };

      expect(textOf(buildResult({ findings: [one] }))).toContain(
        '1 published Advisory names this version of Apache HTTP Server.'
      );
    });

    it('claims no fixing version, because NVD gave none', () => {
      expect(text).not.toMatch(/Fixed in|or later/);
    });

    it('says to check what is installed before acting', () => {
      expect(text).toContain(
        'What to do: Check the installed Apache HTTP Server against these Advisories, and update it if it is unpatched.'
      );
    });

    // CONTEXT.md lists these as words to avoid for the Target and for a Detected Component.
    it('keeps to the glossary’s words', () => {
      const rich = textOf(
        buildResult({
          findings: [onUbuntu],
          unexaminedScriptCount: 2,
          advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z',
        })
      );

      expect(rich).not.toMatch(/\b(?:the|this|a) site\b|\bsite’s\b|\bSite\b|\blibrar(?:y|ies)\b|\bpackages?\b/);
    });

    describe('with a long list of Advisories', () => {
      const many = {
        ...apache,
        advisories: Array.from({ length: 102 }, (_unused, index) => nvd(`CVE-2020-${1000 + index}`, 'High')),
      };
      const longResult = buildResult({ findings: [many] });
      const [inView = '', foldedAway = ''] = renderReport(longResult).split('<details');

      it('says how many there are', () => {
        expect(textOf(longResult)).toContain('102 published Advisories name this version of Apache HTTP Server.');
      });

      it('lists the first 20 in view', () => {
        expect([inView.includes('CVE-2020-1019'), inView.includes('CVE-2020-1020')]).toEqual([true, false]);
      });

      // CONTEXT.md: a Finding is a Detected Component together with every Advisory that matches it.
      it('carries every other Advisory too, folded away under a count', () => {
        expect([
          foldedAway.includes('<summary>82 more Advisories</summary>'),
          foldedAway.includes('CVE-2020-1020'),
          foldedAway.includes('CVE-2020-1101'),
        ]).toEqual([true, true, true]);
      });

      it('folds nothing away for a list of 20 or fewer', () => {
        expect(renderReport(buildResult({ findings: [apache] }))).not.toContain('<details');
      });

      it('uses the singular for one Advisory folded away', () => {
        const twentyOne = { ...many, advisories: many.advisories.slice(0, 21) };

        expect(renderReport(buildResult({ findings: [twentyOne] }))).toContain('<summary>1 more Advisory</summary>');
      });
    });
  });

  describe('untrusted text from the Target', () => {
    const hostile = '<script>alert("x")</script><img src=x onerror=alert(1)>';

    it('escapes evidence', () => {
      const html = renderReport(
        buildResult({
          findings: [buildFinding({ sightings: [{ pageAddress: 'https://example.com/', evidence: [hostile] }] })],
        })
      );

      expect(html).toContain('&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;');
    });

    it('escapes page addresses', () => {
      const html = renderReport(buildResult({ scannedPages: [{ address: `https://example.com/?q=${hostile}` }] }));

      expect(html).not.toContain('<script>');
    });

    it('escapes the Entered Address and the Target', () => {
      const html = renderReport(buildResult({ enteredAddress: `a&b'${hostile}`, target: hostile }));

      expect(html).toContain('a&amp;b&#39;&lt;script&gt;');
    });

    it('escapes the Outcome detail', () => {
      const html = renderReport(buildResult({ outcome: 'Blocked', outcomeDetail: hostile }));

      expect(html).not.toContain('<img');
    });
  });

  describe('a scan that did not finish', () => {
    const unreachable = buildResult({
      outcome: 'Unreachable',
      outcomeDetail: 'The address never answered.',
      target: null,
      scannedPages: [],
    });
    const blockedEarly = buildResult({
      outcome: 'Blocked',
      outcomeDetail: 'The Target answered 429.',
      scannedPages: [],
    });
    const blockedLate = buildResult({
      outcome: 'Blocked',
      outcomeDetail: 'The Target answered 429.',
      findings: [buildFinding()],
    });

    it('leads an Unreachable scan with that fact and the reason', () => {
      expect(textOf(unreachable)).toEqual(
        expect.stringMatching(/Unreachable.*The address never answered\..*Coverage Statement/)
      );
    });

    it.each([
      ['Unreachable', unreachable],
      ['Blocked', blockedEarly],
    ])('never presents an %s scan as having no Findings', (_outcome, result) => {
      expect(textOf(result)).not.toMatch(/No Findings|0 (Critical|High|Medium|Low|Informational)/);
    });

    it('says an Unreachable scan has no Target', () => {
      expect(textOf(unreachable)).toContain('Target None: the Entered Address never answered');
    });

    it('leads a Blocked scan with that fact, ahead of any Findings', () => {
      const text = textOf(blockedLate);

      expect(text.indexOf('The Target answered 429.')).toBeLessThan(text.indexOf('Missing Referrer-Policy'));
    });

    it('marks Findings from before a block as partial', () => {
      expect(textOf(blockedLate)).toMatch(
        /Partial: these Findings cover only the pages examined before the scan was blocked/
      );
    });

    it('says a Cut Short scan stopped at the Page Budget', () => {
      expect(textOf(buildResult({ outcome: 'Cut Short' }))).toMatch(/Cut Short.*Page Budget/);
    });
  });

  describe('Coverage Statement', () => {
    it('says how many Scanned Pages were examined and lists them', () => {
      const text = textOf(
        buildResult({ scannedPages: [{ address: 'https://example.com/' }, { address: 'https://example.com/about' }] })
      );

      expect(text).toEqual(expect.stringMatching(/2 Scanned Pages.*https:\/\/example\.com\/about/));
    });

    it('uses the singular for one Scanned Page', () => {
      expect(textOf(buildResult())).toContain('1 Scanned Page ');
    });

    it('states the Page Budget the scan ran under', () => {
      expect(textOf(buildResult())).toContain('1 Scanned Page examined, of a Page Budget of 25.');
    });

    it('says in the Coverage Statement itself when the Page Budget cut the scan short', () => {
      expect(coverageOf(buildResult({ outcome: 'Cut Short' }))).toContain(
        'The scan stopped at its Page Budget with links still unvisited, so the pages it did not reach are not covered.'
      );
    });

    it.each(['Complete', 'Blocked'] as const)('says no such thing for a %s scan', (outcome) => {
      expect(coverageOf(buildResult({ outcome }))).not.toContain('stopped at its Page Budget');
    });

    it('says how many linked pages did not load', () => {
      expect(coverageOf(buildResult({ pagesNotLoaded: 3 }))).toContain(
        '3 linked pages did not load and were not examined.'
      );
    });

    it('uses the singular for one linked page that did not load', () => {
      expect(coverageOf(buildResult({ pagesNotLoaded: 1 }))).toContain(
        '1 linked page did not load and was not examined.'
      );
    });

    it('says nothing about pages that did not load when all did', () => {
      expect(coverageOf(buildResult())).not.toContain('did not load');
    });

    it('says how many linked pages the Target asked crawlers to stay out of', () => {
      expect(textOf(buildResult({ robotsFile: 'found', pagesAskedToAvoid: 3 }))).toContain(
        'The Target’s robots.txt asked crawlers to stay out of 3 linked pages. They were not requested.'
      );
    });

    it('uses the singular for one page the scan stayed out of', () => {
      expect(textOf(buildResult({ robotsFile: 'found', pagesAskedToAvoid: 1 }))).toContain('1 linked page. It was');
    });

    it('says when robots.txt put no linked page off limits', () => {
      expect(textOf(buildResult({ robotsFile: 'found' }))).toContain(
        'The Target’s robots.txt put none of the linked pages off limits.'
      );
    });

    it('says when the Target has no robots.txt', () => {
      expect(textOf(buildResult())).toContain('The Target has no robots.txt, so no page was off limits.');
    });

    it('says when robots.txt could not be read and so no links were followed', () => {
      expect(textOf(buildResult({ robotsFile: 'unavailable' }))).toContain(
        'The Target’s robots.txt could not be read, so the scan followed no links and examined only the entry page.'
      );
    });

    it('says nothing about robots.txt for a scan that stopped at the entry page', () => {
      expect(textOf(buildResult({ robotsFile: 'not-read', outcome: 'Unreachable', scannedPages: [] }))).not.toContain(
        'robots.txt'
      );
    });

    it('states which Advisory data was used and how current it was', () => {
      expect(textOf(buildResult())).toContain(
        'Advisories came from the Retire.js repository, current as of 2026-11-11.'
      );
    });

    it('says which Findings were re-checked after the scan', () => {
      expect(textOf(buildResult({ advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z' }))).toContain(
        'Findings for Detected Components were re-checked on 2027-03-02 without visiting the Target again.'
      );
    });

    it('says nothing about a re-check when there has been none', () => {
      expect(textOf(buildResult())).not.toContain('re-checked');
    });

    it('says when no Advisory data was used', () => {
      expect(textOf(buildResult({ advisorySource: null, advisoriesAsOf: null }))).toContain(
        'No Advisory data was used, so components were not matched against Advisories.'
      );
    });

    it('lists every Detected Component, including those with no Advisories', () => {
      const result = buildResult({
        detectedComponents: [
          { name: 'jquery', version: '3.7.1', identifiedFrom: 'served-code', sightings: [] },
          { name: 'vue', version: '3.4.0', identifiedFrom: 'served-code', sightings: [] },
        ],
      });

      expect(textOf(result)).toEqual(expect.stringMatching(/Detected Components.*jquery 3\.7\.1.*vue 3\.4\.0/));
    });

    describe('what the NVD listed for Detected Components', () => {
      const LOOKED_UP_AT = '2026-11-28T12:00:00.000Z';
      const entry = {
        summary: 'Description of CVE-2020-11023.',
        severity: 'Medium' as const,
        identifiers: ['CVE-2020-11023'],
        references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11023'],
        range: null,
      };
      const asked = (nvd: DetectedComponent['nvd']): ScanResult =>
        buildResult({
          detectedComponents: [
            { name: 'jquery', version: '1.12.4', identifiedFrom: 'served-code', sightings: [], nvd },
          ],
        });

      it.each<[string, ComponentNvdLookup, string]>([
        [
          'found Advisories',
          { status: 'found', advisories: [entry], lookedUpAt: LOOKED_UP_AT },
          'jquery 1.12.4: Advisories found in the NVD on 2026-11-28.',
        ],
        [
          'found none',
          { status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT },
          'jquery 1.12.4: the NVD listed no Advisories for this version on 2026-11-28.',
        ],
        [
          'could not be asked',
          { status: 'unavailable' },
          'jquery 1.12.4: the NVD could not be reached, so this version was not checked there.',
        ],
        [
          'was not asked',
          { status: 'not-known' },
          'jquery 1.12.4: not checked in the NVD, because the scanner has no NVD name for it.',
        ],
      ])('says what happened when the NVD %s', (_case, nvd, sentence) => {
        expect(coverageOf(asked(nvd))).toContain(sentence);
      });

      it('says the NVD was a source as well as the Retire.js data', () => {
        expect(coverageOf(asked({ status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT }))).toContain(
          'Advisories came from the Retire.js repository, current as of 2026-11-11, and from the NVD on the date given for each component.'
        );
      });

      it('names only the Retire.js data when the NVD was not asked about any component', () => {
        expect(coverageOf(asked({ status: 'not-known' }))).toContain(
          'Advisories came from the Retire.js repository, current as of 2026-11-11.'
        );
      });

      it('carries the notice NVD asks for, and what an NVD lookup cannot return', () => {
        expect(coverageOf(asked({ status: 'unavailable' }))).toEqual(
          expect.stringMatching(
            /An Advisory the NVD has not yet analysed cannot be found this way\..*This product uses data from the NVD API but is not endorsed or certified by the NVD\./
          )
        );
      });

      it('carries the notice once, however many components were looked up there', () => {
        const base = asked({ status: 'unavailable' });
        const both = {
          ...base,
          detectedComponents: [
            ...base.detectedComponents,
            {
              name: 'nginx',
              version: '1.18.0',
              identifiedFrom: 'self-report' as const,
              sightings: [],
              nvd: { status: 'found' as const, advisories: [], lookedUpAt: LOOKED_UP_AT },
            },
          ],
        };

        expect(coverageOf(both).split('This product uses data from the NVD API')).toHaveLength(2);
      });

      it('leaves the NVD notice out when no component was looked up there', () => {
        expect(coverageOf(asked({ status: 'not-known' }))).not.toContain('NVD API');
      });

      it('says a re-check asked the NVD again, and which answer each component’s date is from', () => {
        const rechecked = {
          ...asked({ status: 'found', advisories: [entry], lookedUpAt: LOOKED_UP_AT }),
          advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z',
        };

        expect(coverageOf(rechecked)).toContain(
          'Each component was looked up in the NVD again. The date given for it above is that of the answer used, which is an earlier one when the NVD could not be asked.'
        );
      });

      it('says nothing about the NVD in a re-check when no component was looked up there', () => {
        const rechecked = { ...asked({ status: 'not-known' }), advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z' };

        expect(coverageOf(rechecked)).not.toContain('looked up in the NVD again');
      });

      // CONTEXT.md lists these as words to avoid for a Detected Component.
      it('keeps to the glossary’s words', () => {
        const text = coverageOf({
          ...asked({ status: 'found', advisories: [entry], lookedUpAt: LOOKED_UP_AT }),
          detectedComponents: [
            {
              name: 'jquery',
              version: '1.12.4',
              identifiedFrom: 'served-code',
              sightings: [],
              nvd: { status: 'unavailable' },
            },
            {
              name: 'vue',
              version: '2.6.10',
              identifiedFrom: 'served-code',
              sightings: [],
              nvd: { status: 'not-known' },
            },
            {
              name: 'lodash',
              version: '4.17.15',
              identifiedFrom: 'served-code',
              sightings: [],
              nvd: { status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT },
            },
          ],
          advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z',
        });

        expect(text).not.toMatch(/\blibrar(?:y|ies)\b|\bpackages?\b/);
      });
    });

    it('says when no component was identified, and what it could not have identified', () => {
      expect(textOf(buildResult())).toEqual(
        expect.stringMatching(/No third-party components were identified\..*in a form none of these recognise/)
      );
    });

    it('says how many script files could not be looked inside', () => {
      expect(textOf(buildResult({ unexaminedScriptCount: 3 }))).toContain(
        '3 script files were too large or too slow to look inside, so a component bundled there, a secret or unsafe code in them would be missed.'
      );
    });

    it('uses the singular for one script file that could not be looked inside', () => {
      expect(textOf(buildResult({ unexaminedScriptCount: 1 }))).toContain(
        '1 script file was too large or too slow to look inside, so a component bundled there, a secret or unsafe code in it would be missed.'
      );
    });

    it('says nothing about script files when all were looked inside', () => {
      expect(textOf(buildResult())).not.toContain('too large or too slow');
    });

    describe('components the Target reported about itself', () => {
      const LOOKED_UP_AT = '2026-11-14T12:00:00.000Z';
      const listed = {
        summary: 'Description of CVE-2021-23017.',
        severity: 'High' as const,
        identifiers: ['CVE-2021-23017'],
        references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-23017'],
        range: null,
      };
      const nginx = (nvd: ComponentNvdLookup): DetectedComponent => ({
        name: 'nginx',
        version: '1.18.0',
        identifiedFrom: 'self-report',
        sightings: [],
        nvd,
      });
      const reported = (nvd: ComponentNvdLookup): ScanResult => buildResult({ detectedComponents: [nginx(nvd)] });

      it('says nothing of them when the Target reported none', () => {
        expect(textOf(buildResult())).not.toMatch(/Reported by the Target|NVD/);
      });

      it('lists them in a group of their own, marked Unconfirmed, apart from those identified from served code', () => {
        const result = buildResult({
          detectedComponents: [
            { name: 'jquery', version: '3.7.1', identifiedFrom: 'served-code', sightings: [] },
            nginx({ status: 'not-known' }),
          ],
        });

        expect(textOf(result)).toEqual(
          expect.stringMatching(
            /Detected Components\s+Identified from the code the Target served:\s+jquery 3\.7\.1.*Reported by the Target about itself \(Unconfirmed\):\s+nginx 1\.18\.0/
          )
        );
      });

      // What limits identification from served code says nothing about what a Target reports.
      it('says what identification from served code can miss before it lists what the Target reported', () => {
        expect(textOf(reported({ status: 'not-known' }))).toEqual(
          expect.stringMatching(
            /In the code the Target served, components are identified from .* is not identified\.\s+Reported by the Target about itself/
          )
        );
      });

      // CONTEXT.md: a Detected Component is not "server software" of a kind of its own.
      it('keeps to the glossary’s words', () => {
        expect(textOf(reported({ status: 'found', advisories: [listed], lookedUpAt: LOOKED_UP_AT }))).not.toMatch(
          /server software/i
        );
      });

      it('says so when none was identified from served code but the Target reported some', () => {
        expect(textOf(reported({ status: 'not-known' }))).toContain(
          'No components were identified from the code the Target served.'
        );
      });

      it('still lists them when no Advisory data was used, which they do not need', () => {
        const withoutData = { ...reported({ status: 'not-known' }), advisorySource: null, advisoriesAsOf: null };

        expect(textOf(withoutData)).toEqual(
          expect.stringMatching(
            /Detected Components\s+No Advisory data was used, so no component could be identified from the code the Target served\.\s+Reported by the Target about itself \(Unconfirmed\):\s+nginx 1\.18\.0/
          )
        );
      });

      it.each<[string, ComponentNvdLookup, string]>([
        [
          'found Advisories',
          { status: 'found', advisories: [listed], lookedUpAt: LOOKED_UP_AT },
          'nginx 1.18.0: Advisories found in the NVD on 2026-11-14.',
        ],
        [
          'found none',
          { status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT },
          'nginx 1.18.0: the NVD listed no Advisories for this version on 2026-11-14.',
        ],
        [
          'could not be asked',
          { status: 'unavailable' },
          'nginx 1.18.0: the NVD could not be reached, so this version was not checked.',
        ],
        [
          'has no name for the product at that version',
          { status: 'not-known' },
          'nginx 1.18.0: not checked, because the scanner has no NVD name for this product at this version.',
        ],
      ])('says what happened when the NVD %s', (_case, nvd, sentence) => {
        expect(textOf(reported(nvd))).toContain(sentence);
      });

      it('carries the notice NVD asks for whenever the NVD was asked', () => {
        expect(textOf(reported({ status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT }))).toContain(
          'This product uses data from the NVD API but is not endorsed or certified by the NVD.'
        );
      });

      it('says what an NVD lookup cannot return', () => {
        expect(textOf(reported({ status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT }))).toContain(
          'An Advisory the NVD has not yet analysed cannot be found this way.'
        );
      });

      it('leaves the NVD notice out when the NVD was never asked', () => {
        expect(textOf(reported({ status: 'not-known' }))).not.toContain('NVD API');
      });
    });

    it('lists the Checks the scan ran', () => {
      expect(textOf(buildResult())).toEqual(
        expect.stringMatching(/Checks performed.*Missing Referrer-Policy.*No Content-Security-Policy/)
      );
    });

    it('says that served code is read for known patterns, not run or followed', () => {
      expect(coverageOf(buildResult())).toMatch(
        /match the text of script files and of each page’s own HTML against known patterns\. They do not run the code or follow a value through it/
      );
    });

    it('says what reading code that way misses, and that a match is not proof', () => {
      expect(coverageOf(buildResult())).toContain(
        'unsafe code written another way, is not recognised, and a match is not proof that the code is ever reached.'
      );
    });

    it('says what a Passive Scan cannot see', () => {
      expect(textOf(buildResult())).toMatch(/Passive Scan.*cannot see/);
    });
  });
});
