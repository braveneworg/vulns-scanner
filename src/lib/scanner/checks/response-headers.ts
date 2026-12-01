/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Observation } from '@/lib/scanner/types/Observation';

/** Every value the page's response carried for a header, matched without regard to letter case. */
export const headerValues = ({ responseHeaders }: Observation, headerName: string): string[] => {
  const wanted = headerName.toLowerCase();

  return responseHeaders.filter(({ name }) => name.toLowerCase() === wanted).map(({ value }) => value.trim());
};

/** One directive of a Content-Security-Policy, for example `script-src 'self'`. */
export interface PolicyDirective {
  name: string;
  sources: string[];
  /** The directive as the Target wrote it, with whitespace collapsed. */
  text: string;
}

export type ContentSecurityPolicy = PolicyDirective[];

const parseDirective = (directive: string): PolicyDirective => {
  const [name = '', ...sources] = directive.split(/\s+/);

  return {
    name: name.toLowerCase(),
    sources: sources.map((source) => source.toLowerCase()),
    text: [name, ...sources].join(' '),
  };
};

/**
 * Splits policy text into policies and directives. One header value may carry
 * several comma-separated policies; a browser enforces all of them.
 */
export const parseContentSecurityPolicies = (values: string[]): ContentSecurityPolicy[] =>
  values
    .flatMap((value) => value.split(','))
    .map((policy) =>
      policy
        .split(';')
        .map((directive) => directive.trim())
        .filter((directive) => directive !== '')
        .map(parseDirective)
    )
    .filter((policy) => policy.length > 0);

/** The policies sent as response headers. Report-only policies are not enforced, so they do not count. */
export const headerPolicies = (observation: Observation): ContentSecurityPolicy[] =>
  parseContentSecurityPolicies(headerValues(observation, 'content-security-policy'));

/** Every policy the browser enforces on the page: response headers and meta tags. */
export const enforcedPolicies = (observation: Observation): ContentSecurityPolicy[] => [
  ...headerPolicies(observation),
  ...parseContentSecurityPolicies(observation.metaContentSecurityPolicies),
];

export const findDirective = (policy: ContentSecurityPolicy, directiveName: string): PolicyDirective | undefined =>
  policy.find(({ name }) => name === directiveName);
