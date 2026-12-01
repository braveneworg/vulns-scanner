/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { buildObservation, findingNames, headersWith } from '@/lib/scanner/test-utils/observation-fixture';
import { opening } from '@/lib/scanner/test-utils/opening-browser';
import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import type { NvdAdvisoryLookup, NvdLookup } from '@/lib/scanner/types/NvdLookup';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { runScan } from './ScanService';

const NGINX_CPE = 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*';
const LOOKED_UP_AT = '2026-11-14T12:00:00.000Z';

const advisory = (id: string, severity: Advisory['severity'], knownExploitedSince?: string): Advisory => ({
  summary: `Description of ${id}.`,
  severity,
  identifiers: [id],
  references: [`https://nvd.nist.gov/vuln/detail/${id}`],
  range: null,
  ...(knownExploitedSince === undefined ? {} : { knownExploitedSince }),
});

const found = (...advisories: Advisory[]): NvdLookup => ({ status: 'found', advisories, lookedUpAt: LOOKED_UP_AT });

const scan = (banner: string, lookupNvdAdvisories?: NvdAdvisoryLookup): Promise<ScanResult> =>
  runScan({
    entry: { enteredAddress: 'example.com', candidates: ['https://example.com/'], schemeTyped: true },
    openBrowser: opening({
      loadPage: () =>
        Promise.resolve({
          kind: 'loaded',
          observation: buildObservation({ headers: headersWith({ Server: banner }) }),
        }),
      readRobotsFile: () => Promise.resolve({ status: 'missing' }),
      checkPlainHttp: () => Promise.resolve('not-checked'),
    }),
    lookupNvdAdvisories,
    pause: () => Promise.resolve(),
  });

describe('runScan, for components the Target reported about itself', () => {
  it('looks up the product and version a Target announced', async () => {
    const lookup = vi.fn<NvdAdvisoryLookup>(() => Promise.resolve(found()));

    await scan('nginx/1.18.0', lookup);

    expect(lookup.mock.calls.map(([cpeName]) => cpeName)).toEqual([NGINX_CPE]);
  });

  it('reports one Unconfirmed Finding for the software, listing its Advisories in the order given', async () => {
    const exploited = advisory('CVE-2021-23017', 'High', '2022-03-25');
    const { findings } = await scan('nginx/1.18.0', () =>
      Promise.resolve(found(exploited, advisory('CVE-2020-0001', 'Critical')))
    );

    expect(findings[0]).toMatchObject({
      kind: 'component',
      component: 'nginx',
      version: '1.18.0',
      confidence: 'Unconfirmed',
      severity: 'Critical',
      advisories: [{ identifiers: ['CVE-2021-23017'] }, { identifiers: ['CVE-2020-0001'] }],
      sightings: [{ pageAddress: 'https://example.com/', evidence: ['Server: nginx/1.18.0'] }],
    });
  });

  it('still reports the disclosed version as its own Weakness', async () => {
    const { findings } = await scan('nginx/1.18.0', () => Promise.resolve(found(advisory('CVE-2020-0001', 'High'))));

    expect(findingNames(findings)).toEqual(['nginx@1.18.0', 'version-disclosed']);
  });

  it('records what it found out about each component the Target reported', async () => {
    await expect(
      scan('Apache/2.4.41 (Ubuntu)', () => Promise.resolve(found(advisory('CVE-2020-0001', 'High'))))
    ).resolves.toMatchObject({
      detectedComponents: [
        {
          name: 'Apache HTTP Server',
          version: '2.4.41',
          identifiedFrom: 'self-report',
          distribution: 'Ubuntu',
          nvd: { status: 'found', advisories: [{ identifiers: ['CVE-2020-0001'] }], lookedUpAt: LOOKED_UP_AT },
        },
      ],
    });
  });

  it('makes no Finding when NVD lists nothing for the version, and records that', async () => {
    const result = await scan('nginx/1.18.0', () => Promise.resolve(found()));

    expect([
      findingNames(result.findings),
      result.detectedComponents.map(({ name, version, distribution, nvd }) => ({ name, version, distribution, nvd })),
    ]).toEqual([
      ['version-disclosed'],
      [
        {
          name: 'nginx',
          version: '1.18.0',
          distribution: undefined,
          nvd: { status: 'found', advisories: [], lookedUpAt: LOOKED_UP_AT },
        },
      ],
    ]);
  });

  it('completes the scan when the lookup could not be made, and records that', async () => {
    await expect(scan('nginx/1.18.0', () => Promise.resolve({ status: 'unavailable' }))).resolves.toMatchObject({
      outcome: 'Complete',
      detectedComponents: [{ name: 'nginx', nvd: { status: 'unavailable' } }],
    });
  });

  it('does not look up software it has no NVD name for, and records that', async () => {
    const lookup = vi.fn<NvdAdvisoryLookup>(() => Promise.resolve(found()));

    await expect(scan('SimpleHTTP/0.6', lookup)).resolves.toMatchObject({
      detectedComponents: [{ name: 'SimpleHTTP', version: '0.6', nvd: { status: 'not-known' } }],
    });
    expect(lookup).not.toHaveBeenCalled();
  });

  it('looks up each product in a banner, one after another', async () => {
    const lookup = vi.fn<NvdAdvisoryLookup>(() => Promise.resolve(found()));

    await scan('Apache/2.4.41 OpenSSL/1.1.1f', lookup);

    expect(lookup.mock.calls.map(([cpeName]) => cpeName.split(':').slice(3, 6).join(':'))).toEqual([
      'apache:http_server:2.4.41',
      'openssl:openssl:1.1.1f',
    ]);
  });

  it('records the software as not looked up when no lookup is configured', async () => {
    await expect(scan('nginx/1.18.0')).resolves.toMatchObject({
      detectedComponents: [{ name: 'nginx', nvd: { status: 'unavailable' } }],
    });
  });

  it('records no such component for a Target that reports none', async () => {
    await expect(scan('nginx')).resolves.toMatchObject({ detectedComponents: [] });
  });
});
