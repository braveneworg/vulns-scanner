import { buildObservation, headersWith } from '@/lib/scanner/test-utils/observation-fixture';

import { detectServerSoftware } from './server-software';

const HOME = 'https://example.com/';

const softwareFrom = (headers: Record<string, string>, pageAddress = HOME) =>
  detectServerSoftware([buildObservation({ pageAddress, headers: headersWith(headers) })]);

describe('detectServerSoftware', () => {
  it('finds nothing when no header gives a version', () => {
    expect(softwareFrom({ Server: 'cloudflare', 'X-Powered-By': 'Express' })).toEqual([]);
  });

  it('reads the product and version from a Server banner', () => {
    expect(softwareFrom({ Server: 'nginx/1.18.0' })).toEqual([
      {
        product: 'nginx',
        version: '1.18.0',
        cpeName: 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*',
        distribution: null,
        sightings: [{ pageAddress: HOME, evidence: ['Server: nginx/1.18.0'] }],
      },
    ]);
  });

  it('notes the distribution a banner names, since distributions patch without changing the version', () => {
    expect(softwareFrom({ Server: 'Apache/2.4.41 (Ubuntu)' })).toMatchObject([
      {
        product: 'Apache HTTP Server',
        version: '2.4.41',
        cpeName: 'cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*',
        distribution: 'Ubuntu',
      },
    ]);
  });

  it('reads every product a banner lists', () => {
    const software = softwareFrom({ Server: 'Apache/2.4.41 (Debian) OpenSSL/1.1.1f PHP/7.4.3' });

    expect(software.map(({ product, version }) => `${product} ${version}`)).toEqual([
      'Apache HTTP Server 2.4.41',
      'OpenSSL 1.1.1f',
      'PHP 7.4.3',
    ]);
  });

  it.each([
    [
      'Server',
      'Microsoft-IIS/10.0',
      'Microsoft IIS',
      'cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*',
    ],
    ['X-Powered-By', 'PHP/8.1.2', 'PHP', 'cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*'],
    ['Server', 'openresty/1.21.4.1', 'OpenResty', 'cpe:2.3:a:openresty:openresty:1.21.4.1:*:*:*:*:*:*:*'],
  ])('recognises %s: %s as %s', (header, value, product, cpeName) => {
    expect(softwareFrom({ [header]: value })).toMatchObject([{ product, cpeName }]);
  });

  it('keeps a product it has no NVD name for, without a name to look up', () => {
    expect(softwareFrom({ Server: 'SimpleHTTP/0.6' })).toMatchObject([
      { product: 'SimpleHTTP', version: '0.6', cpeName: null },
    ]);
  });

  it('reports one product and version once, listing every Scanned Page that showed it', () => {
    const software = detectServerSoftware([
      buildObservation({ pageAddress: HOME, headers: headersWith({ Server: 'nginx/1.18.0' }) }),
      buildObservation({ pageAddress: `${HOME}about`, headers: headersWith({ Server: 'nginx/1.18.0' }) }),
    ]);

    expect(software.map(({ sightings }) => sightings.map(({ pageAddress }) => pageAddress))).toEqual([
      [HOME, `${HOME}about`],
    ]);
  });

  it('never builds a lookup name from text that is not a plain version', () => {
    expect(softwareFrom({ Server: 'nginx/1.18.0:*:evil' })).toMatchObject([
      { version: '1.18.0', cpeName: 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*' },
    ]);
  });

  it('does not take a dot that ends a sentence as part of the version', () => {
    expect(softwareFrom({ Server: 'Powered by nginx/1.18.0.' })).toMatchObject([{ version: '1.18.0' }]);
  });

  it('ignores an absurdly long banner', () => {
    expect(softwareFrom({ Server: `nginx/1.18.0 ${'x'.repeat(600)}` })).toEqual([]);
  });
});
