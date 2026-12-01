/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Check } from '@/lib/scanner/types/Check';
import type { Observation } from '@/lib/scanner/types/Observation';

import {
  type ContentSecurityPolicy,
  enforcedPolicies,
  findDirective,
  headerPolicies,
  headerValues,
} from './response-headers';

const FRAMING_REFUSALS: readonly string[] = ['deny', 'sameorigin'];
const VERSION_HEADERS: readonly string[] = ['Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version'];
const VERSION_NUMBER = /\d+\.\d+/;
const ANY_ORIGIN_SOURCES: readonly string[] = ['*', 'https:', 'http:', 'data:'];
const HASH_OR_NONCE_PREFIXES: readonly string[] = ["'nonce-", "'sha256-", "'sha384-", "'sha512-"];
const NO_SCRIPT_LIMIT = 'The policy has no script-src or default-src directive.';

const quoteHeader = (name: string, values: string[]): string[] => values.map((value) => `${name}: ${value}`);

/**
 * What one policy leaves open for scripts, or null when it restricts them.
 * Browsers ignore 'unsafe-inline' beside a nonce or hash, and ignore host and
 * scheme sources beside 'strict-dynamic'.
 */
const scriptAllowance = (policy: ContentSecurityPolicy): string | null => {
  const directive = findDirective(policy, 'script-src') ?? findDirective(policy, 'default-src');

  if (directive === undefined) {
    return NO_SCRIPT_LIMIT;
  }

  const { sources, text } = directive;
  const hasNonceOrHash = sources.some((source) => HASH_OR_NONCE_PREFIXES.some((prefix) => source.startsWith(prefix)));
  const allowsInline = sources.includes("'unsafe-inline'") && !hasNonceOrHash;
  const allowsAnyOrigin =
    sources.some((source) => ANY_ORIGIN_SOURCES.includes(source)) && !sources.includes("'strict-dynamic'");

  return allowsInline || allowsAnyOrigin ? text : null;
};

const examinePermissivePolicy = (observation: Observation): string[] | null => {
  const policies = enforcedPolicies(observation);
  const allowances = policies.map(scriptAllowance);
  // Every policy applies at once, so one strict policy is enough to restrict scripts.
  const open = allowances.filter((allowance) => allowance !== null);

  return policies.length > 0 && open.length === policies.length ? open : null;
};

const examineClickjacking = (observation: Observation): string[] | null => {
  const frameOptions = headerValues(observation, 'x-frame-options');
  const refusesFraming = frameOptions.some((value) => FRAMING_REFUSALS.includes(value.toLowerCase()));
  // frame-ancestors only works as a response header; browsers ignore it in a meta tag.
  const limitsAncestors = headerPolicies(observation).some(
    (policy) => findDirective(policy, 'frame-ancestors') !== undefined
  );

  return refusesFraming || limitsAncestors ? null : quoteHeader('X-Frame-Options', frameOptions);
};

const examineContentTypeOptions = (observation: Observation): string[] | null => {
  const values = headerValues(observation, 'x-content-type-options');

  return values.some((value) => value.toLowerCase() === 'nosniff')
    ? null
    : quoteHeader('X-Content-Type-Options', values);
};

const examineVersionDisclosure = (observation: Observation): string[] | null => {
  const disclosures = VERSION_HEADERS.flatMap((name) =>
    quoteHeader(
      name,
      headerValues(observation, name).filter((value) => VERSION_NUMBER.test(value))
    )
  );

  return disclosures.length > 0 ? disclosures : null;
};

export const HEADER_CHECKS: Check[] = [
  {
    id: 'missing-content-security-policy',
    area: 'Headers',
    title: 'No Content-Security-Policy',
    severity: 'Medium',
    explanation:
      'The page sets no Content-Security-Policy, so the browser will run any script that ends up in it. A policy limits the damage of a cross-site scripting flaw.',
    remediation: 'Send a Content-Security-Policy header that names the origins scripts may load from.',
    examine: (observation) => (enforcedPolicies(observation).length > 0 ? null : []),
  },
  {
    id: 'missing-clickjacking-protection',
    area: 'Headers',
    title: 'No clickjacking protection',
    severity: 'Medium',
    explanation:
      'Nothing stops another site from showing this page inside an invisible frame and tricking a visitor into clicking on it.',
    remediation:
      "Send Content-Security-Policy with frame-ancestors 'none' (or 'self'), or X-Frame-Options: DENY (or SAMEORIGIN).",
    examine: examineClickjacking,
  },
  {
    id: 'permissive-content-security-policy',
    area: 'Headers',
    title: 'Content-Security-Policy allows inline or any-origin scripts',
    severity: 'Low',
    explanation:
      'The page has a Content-Security-Policy, but it still lets inline scripts or scripts from any origin run, which removes most of its protection against cross-site scripting.',
    remediation: "Limit script-src to named origins and use nonces or hashes instead of 'unsafe-inline'.",
    examine: examinePermissivePolicy,
  },
  {
    id: 'missing-x-content-type-options',
    area: 'Headers',
    title: 'Missing X-Content-Type-Options',
    severity: 'Low',
    explanation:
      'Without X-Content-Type-Options: nosniff, a browser may guess a file is a script or stylesheet when the server said otherwise.',
    remediation: 'Send X-Content-Type-Options: nosniff on every response.',
    examine: examineContentTypeOptions,
  },
  {
    id: 'missing-referrer-policy',
    area: 'Headers',
    title: 'Missing Referrer-Policy',
    severity: 'Low',
    explanation:
      'The page sets no Referrer-Policy, so how much of its address is passed to other sites is left to each browser’s default.',
    remediation: 'Send Referrer-Policy: strict-origin-when-cross-origin, or a stricter value.',
    examine: (observation) => (headerValues(observation, 'referrer-policy').length > 0 ? null : []),
  },
  {
    id: 'version-disclosed',
    area: 'Headers',
    title: 'Server or framework version disclosed',
    severity: 'Low',
    explanation:
      'A response header names the exact version of the software serving the page, which tells an attacker which published Advisories to try.',
    remediation: 'Configure the server and framework to leave version numbers out of response headers.',
    examine: examineVersionDisclosure,
  },
];
