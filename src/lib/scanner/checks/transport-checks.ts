/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Check } from '@/lib/scanner/types/Check';
import type { Observation } from '@/lib/scanner/types/Observation';

import { headerValues } from './response-headers';

const MAX_AGE = /max-age\s*=\s*"?(\d+)/i;

const keepsHttps = (value: string): boolean => Number(MAX_AGE.exec(value)?.[1] ?? 0) > 0;

const examineHsts = (observation: Observation): string[] | null => {
  // Browsers ignore Strict-Transport-Security on a page served over HTTP.
  if (!observation.pageAddress.startsWith('https:')) {
    return null;
  }

  const values = headerValues(observation, 'strict-transport-security');

  return values.some(keepsHttps) ? null : values.map((value) => `Strict-Transport-Security: ${value}`);
};

export const TRANSPORT_CHECKS: Check[] = [
  {
    id: 'certificate-invalid',
    area: 'Transport',
    title: 'Certificate invalid or expired',
    severity: 'Critical',
    explanation:
      'A browser would refuse this certificate and warn visitors away. The scan continued past the warning to examine the rest of the Target; a visitor who does the same has no assurance of who they are talking to.',
    remediation: 'Install a current certificate, issued by a trusted authority, that covers this host name.',
    examine: ({ certificateProblem }) => (certificateProblem === null ? null : [certificateProblem]),
  },
  {
    id: 'no-https',
    area: 'Transport',
    title: 'No HTTPS available',
    severity: 'High',
    explanation:
      'HTTPS was tried first and the Target did not offer it, so the scan fell back to HTTP. Everything visitors send and receive can be read and altered in transit.',
    remediation: 'Serve the Target over HTTPS and redirect HTTP to it.',
    examine: ({ httpsUnavailable }) => (httpsUnavailable ? [] : null),
  },
  {
    id: 'http-script-on-https-page',
    area: 'Transport',
    title: 'HTTPS page loads scripts over HTTP',
    severity: 'High',
    explanation:
      'The page is served over HTTPS but asks for a script over HTTP. Whoever can alter that request controls code that runs in the page; browsers that block it leave the page broken instead.',
    remediation: 'Load every script over HTTPS.',
    examine: ({ pageAddress, scriptAddresses }) => {
      const overHttp = scriptAddresses.filter((address) => address.startsWith('http:'));

      return pageAddress.startsWith('https:') && overHttp.length > 0 ? overHttp : null;
    },
  },
  {
    id: 'http-not-redirected',
    area: 'Transport',
    title: 'HTTP not redirected to HTTPS',
    severity: 'Medium',
    explanation:
      'The Target answers a plain HTTP request for its front page without redirecting it to HTTPS, so a visitor who types the address without https:// stays on a connection that can be read and altered in transit.',
    remediation: 'Redirect every HTTP request to the same address over HTTPS.',
    // A Target that offers no HTTPS at all has nothing to redirect to; "No HTTPS available" says so.
    examine: ({ plainHttp, httpsUnavailable }) => (plainHttp === 'served-over-http' && !httpsUnavailable ? [] : null),
  },
  {
    id: 'missing-hsts',
    area: 'Transport',
    title: 'Missing HSTS header',
    severity: 'Medium',
    explanation:
      'Without Strict-Transport-Security, a visitor’s first request can be made over HTTP and intercepted before the Target redirects it to HTTPS.',
    remediation: 'Send Strict-Transport-Security with a max-age of at least six months on every HTTPS response.',
    examine: examineHsts,
  },
];
