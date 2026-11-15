import { headerValues } from '@/lib/scanner/checks/response-headers';
import type { Sighting } from '@/lib/scanner/types/Finding';
import type { Observation } from '@/lib/scanner/types/Observation';

/**
 * Server software a Target announced about itself in a response header. This
 * is a claim, not an observation of the software: it may be patched without
 * the number changing, incomplete, or false (ADR 0004).
 */
export interface ServerSoftware {
  product: string;
  version: string;
  /** The name NVD files this product and version under, or null when the scanner does not know one. */
  cpeName: string | null;
  /** The distribution the banner named, whose packages are patched without a version change. */
  distribution: string | null;
  sightings: Sighting[];
}

interface KnownProduct {
  product: string;
  /** NVD's vendor and product, as they appear in a CPE name. */
  cpe: string;
}

const BANNER_HEADERS: readonly string[] = ['Server', 'X-Powered-By'];
const MAX_BANNER_LENGTH = 512;
/** `nginx/1.18.0`, `OpenSSL/1.1.1f`. The version is digits and dots with at most one trailing letter. */
const PRODUCT_AND_VERSION = /([A-Za-z][\w-]*)\/(\d[\d.]{0,30}[a-z]?)/g;
const DISTRIBUTION = /\((Ubuntu|Debian|CentOS|Red Hat|Fedora|AlmaLinux|Rocky Linux|Amazon Linux)\)/i;

const KNOWN_PRODUCTS = new Map<string, KnownProduct>([
  ['apache', { product: 'Apache HTTP Server', cpe: 'apache:http_server' }],
  ['nginx', { product: 'nginx', cpe: 'f5:nginx' }],
  ['openresty', { product: 'OpenResty', cpe: 'openresty:openresty' }],
  ['microsoft-iis', { product: 'Microsoft IIS', cpe: 'microsoft:internet_information_services' }],
  ['php', { product: 'PHP', cpe: 'php:php' }],
  ['openssl', { product: 'OpenSSL', cpe: 'openssl:openssl' }],
  ['python', { product: 'Python', cpe: 'python:python' }],
]);

const describeProduct = (name: string, version: string): Pick<ServerSoftware, 'product' | 'cpeName'> => {
  const known = KNOWN_PRODUCTS.get(name.toLowerCase());

  // The version comes from the Target, but the pattern that captured it admits only digits, dots and a letter.
  return known === undefined
    ? { product: name, cpeName: null }
    : { product: known.product, cpeName: `cpe:2.3:a:${known.cpe}:${version}:*:*:*:*:*:*:*` };
};

const softwareInBanner = (headerName: string, banner: string, pageAddress: string): ServerSoftware[] => {
  if (banner.length > MAX_BANNER_LENGTH) {
    return [];
  }

  const distribution = DISTRIBUTION.exec(banner)?.[1] ?? null;

  return [...banner.matchAll(PRODUCT_AND_VERSION)].map(([, name = '', captured = '']) => {
    // A sentence-ending dot after the number is not part of the version.
    const version = captured.replace(/\.+$/, '');

    return {
      ...describeProduct(name, version),
      version,
      distribution,
      sightings: [{ pageAddress, evidence: [`${headerName}: ${banner}`] }],
    };
  });
};

const softwareOnPage = (observation: Observation): ServerSoftware[] =>
  BANNER_HEADERS.flatMap((headerName) =>
    headerValues(observation, headerName).flatMap((banner) =>
      softwareInBanner(headerName, banner, observation.pageAddress)
    )
  );

/**
 * Reads the server software a Target announced in its response headers. Each
 * product and version is listed once, with every Scanned Page that showed it.
 */
export const detectServerSoftware = (observations: Observation[]): ServerSoftware[] => {
  const software = new Map<string, ServerSoftware>();

  for (const found of observations.flatMap(softwareOnPage)) {
    const key = `${found.product} ${found.version}`;
    const known = software.get(key);

    software.set(key, known === undefined ? found : { ...known, sightings: [...known.sightings, ...found.sightings] });
  }

  return [...software.values()];
};
