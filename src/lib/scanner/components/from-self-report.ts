/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { headerValues } from '@/lib/scanner/checks/response-headers';
import type { DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { Observation } from '@/lib/scanner/types/Observation';

/**
 * Identifying components from a version the Target reported about itself in a
 * response header. What it reads is a claim, not an observation of the
 * software: it may be patched without the number changing, incomplete, or
 * false. So these components are marked as identified that way, and their
 * Findings are Unconfirmed.
 */

const BANNER_HEADERS: readonly string[] = ['Server', 'X-Powered-By'];
const MAX_BANNER_LENGTH = 512;
/** `nginx/1.18.0`, `OpenSSL/1.1.1f`. The version is digits and dots with at most one trailing letter. */
const PRODUCT_AND_VERSION = /([A-Za-z][\w-]*)\/(\d[\d.]{0,30}[a-z]?)/g;
const DISTRIBUTION = /\((Ubuntu|Debian|CentOS|Red Hat|Fedora|AlmaLinux|Rocky Linux|Amazon Linux)\)/i;

/** The name a product is reported under, for those a banner writes another way. Any other is kept as written. */
const PRODUCT_NAMES: ReadonlyMap<string, string> = new Map([
  ['apache', 'Apache HTTP Server'],
  ['nginx', 'nginx'],
  ['openresty', 'OpenResty'],
  ['microsoft-iis', 'Microsoft IIS'],
  ['php', 'PHP'],
  ['openssl', 'OpenSSL'],
  ['python', 'Python'],
]);

const softwareInBanner = (headerName: string, banner: string, pageAddress: string): DetectedComponent[] => {
  if (banner.length > MAX_BANNER_LENGTH) {
    return [];
  }

  const distribution = DISTRIBUTION.exec(banner)?.[1];

  return [...banner.matchAll(PRODUCT_AND_VERSION)].map(([, name = '', captured = '']) => ({
    name: PRODUCT_NAMES.get(name.toLowerCase()) ?? name,
    // A sentence-ending dot after the number is not part of the version.
    version: captured.replace(/\.+$/, ''),
    identifiedFrom: 'self-report' as const,
    ...(distribution === undefined ? {} : { distribution }),
    sightings: [{ pageAddress, evidence: [`${headerName}: ${banner}`] }],
  }));
};

const softwareOnPage = (observation: Observation): DetectedComponent[] =>
  BANNER_HEADERS.flatMap((headerName) =>
    headerValues(observation, headerName).flatMap((banner) =>
      softwareInBanner(headerName, banner, observation.pageAddress)
    )
  );

/**
 * Reads the software a Target reported about itself in its response headers.
 * Each product and version is one Detected Component, listing every Scanned
 * Page that showed it.
 */
export const detectFromSelfReport = (observations: Observation[]): DetectedComponent[] => {
  const software = new Map<string, DetectedComponent>();

  for (const found of observations.flatMap(softwareOnPage)) {
    const key = `${found.name} ${found.version}`;
    const known = software.get(key);

    software.set(key, known === undefined ? found : { ...known, sightings: [...known.sightings, ...found.sightings] });
  }

  return [...software.values()];
};
