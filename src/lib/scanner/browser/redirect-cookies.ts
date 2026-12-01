/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import type { Request, Response } from 'playwright-core';

/** Chromium itself stops following after 20 redirects. */
const MAX_REDIRECTS = 20;

/** The requests that were redirected on the way to this one, earliest first. */
const redirectsBefore = (request: Request): Request[] => {
  const hops: Request[] = [];

  for (let hop = request.redirectedFrom(); hop !== null && hops.length < MAX_REDIRECTS; hop = hop.redirectedFrom()) {
    hops.unshift(hop);
  }

  return hops;
};

const setCookiesOf = async (hop: Request, origin: string): Promise<string[]> => {
  const response = await hop.response();

  // A cookie another origin set on the way is not the Target's to fix.
  if (response === null || new URL(response.url()).origin !== origin) {
    return [];
  }

  const headers = await response.headersArray();

  return headers.filter(({ name }) => name.toLowerCase() === 'set-cookie').map(({ value }) => value);
};

/**
 * The Set-Cookie values of the redirects that led to a page, for the hops on
 * the page's own origin, in the order they happened. A sign-in or a consent
 * step often sets its cookie on a redirect, where the page's own response
 * headers never show it.
 */
export const readRedirectCookies = async (response: Response): Promise<string[]> => {
  const { origin } = new URL(response.url());
  const cookies = await Promise.all(redirectsBefore(response.request()).map((hop) => setCookiesOf(hop, origin)));

  return cookies.flat();
};
