/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Finding } from '@/lib/scanner/types/Finding';
import type { Observation } from '@/lib/scanner/types/Observation';

/** A response header list written as an object, for hand-written Observations in specs. */
export type HeaderMap = Record<string, string>;

/** Headers of a page that shows none of the header Weaknesses. */
export const HARDENED_HEADERS: HeaderMap = {
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  Server: 'nginx',
};

interface ObservationOverrides extends Partial<Omit<Observation, 'responseHeaders'>> {
  headers?: HeaderMap;
}

/** Builds an Observation of a hardened HTTPS page; override only what a test is about. */
export const buildObservation = ({
  headers = HARDENED_HEADERS,
  ...overrides
}: ObservationOverrides = {}): Observation => ({
  pageAddress: 'https://example.com/',
  statusCode: 200,
  responseHeaders: Object.entries(headers).map(([name, value]) => ({ name, value })),
  redirectSetCookies: [],
  metaContentSecurityPolicies: [],
  links: [],
  scriptAddresses: [],
  runtimeValues: [],
  contentMatches: [],
  unexaminedScripts: [],
  secretSightings: [],
  codeSightings: [],
  sourceMapScripts: [],
  scriptsLackingIntegrity: [],
  formActions: [],
  passwordFormsUsingGet: [],
  hasPasswordField: false,
  visibleText: '',
  plainHttp: 'not-checked',
  certificateProblem: null,
  httpsUnavailable: false,
  ...overrides,
});

/** The hardened headers with some removed and some replaced. */
export const headersWith = (changes: HeaderMap, ...removed: string[]): HeaderMap =>
  Object.fromEntries([
    ...Object.entries(HARDENED_HEADERS).filter(([name]) => !removed.includes(name)),
    ...Object.entries(changes),
  ]);

/** A short name for each Finding, for assertions: a Check's id, or `component@version`. */
export const findingNames = (findings: Finding[]): string[] =>
  findings.map((finding) =>
    finding.kind === 'weakness' ? finding.checkId : `${finding.component}@${finding.version}`
  );
