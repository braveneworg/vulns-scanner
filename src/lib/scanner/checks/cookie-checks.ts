/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Check } from '@/lib/scanner/types/Check';
import type { Observation } from '@/lib/scanner/types/Observation';

import { headerValues } from './response-headers';

/**
 * Cookies are read from the Set-Cookie headers of a page's own response and
 * of the Target's redirects that led to it. Only a cookie's name ever becomes
 * evidence: its value may be a live session.
 */

interface Cookie {
  name: string;
  /** Attribute names, lower-cased: `secure`, `httponly`, `samesite`, … */
  attributes: string[];
}

/** Names that suggest the cookie identifies a signed-in visitor. */
const SESSION_NAME = /sess|sid$|auth|token|jwt|login/i;
/** Anti-forgery cookies are meant to be read by the page's own script. */
const ANTI_FORGERY_NAME = /csrf|xsrf/i;

const parseCookie = (header: string): Cookie[] => {
  const [pair = '', ...attributes] = header.split(';');
  const name = pair.split('=', 1).join('').trim();

  return name === '' || !pair.includes('=')
    ? []
    : [{ name, attributes: attributes.map((attribute) => attribute.split('=', 1).join('').trim().toLowerCase()) }];
};

const cookiesOf = (observation: Observation): Cookie[] =>
  [...observation.redirectSetCookies, ...headerValues(observation, 'set-cookie')].flatMap(parseCookie);

const isSessionCookie = ({ name }: Cookie): boolean => SESSION_NAME.test(name) && !ANTI_FORGERY_NAME.test(name);

/** The names of the cookies that lack an attribute, each once, or null when none does. */
const namesLacking = (cookies: Cookie[], attribute: string): string[] | null => {
  const names = [
    ...new Set(cookies.filter(({ attributes }) => !attributes.includes(attribute)).map(({ name }) => name)),
  ];

  return names.length > 0 ? names : null;
};

export const COOKIE_CHECKS: Check[] = [
  {
    id: 'cookie-without-secure',
    area: 'Cookies',
    title: 'Cookie without Secure',
    severity: 'Medium',
    explanation:
      'A cookie set without the Secure attribute is also sent over plain HTTP, where anyone on the network path can read it.',
    remediation: 'Add the Secure attribute to every cookie the Target sets.',
    // On a page served over HTTP the missing HTTPS is the Finding; Secure cannot help there.
    examine: (observation) =>
      observation.pageAddress.startsWith('https:') ? namesLacking(cookiesOf(observation), 'secure') : null,
  },
  {
    id: 'session-cookie-without-httponly',
    area: 'Cookies',
    title: 'Session cookie without HttpOnly',
    severity: 'Medium',
    explanation:
      'A cookie that looks like a session identifier can be read by any script on the page, so a cross-site scripting flaw would let an attacker take over a visitor’s session.',
    remediation: 'Add the HttpOnly attribute to session cookies.',
    examine: (observation) => namesLacking(cookiesOf(observation).filter(isSessionCookie), 'httponly'),
  },
  {
    id: 'cookie-without-samesite',
    area: 'Cookies',
    title: 'Cookie without SameSite',
    severity: 'Low',
    explanation:
      'A cookie set without SameSite leaves it to each browser’s default whether the cookie is sent with requests that other sites trigger.',
    remediation: 'Set SameSite=Lax or SameSite=Strict on every cookie; use SameSite=None only with Secure.',
    examine: (observation) => namesLacking(cookiesOf(observation), 'samesite'),
  },
];
