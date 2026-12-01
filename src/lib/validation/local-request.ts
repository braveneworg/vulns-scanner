/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

/**
 * The scanner accepts loopback and private Targets, which is safe only while
 * the person asking is the person at this computer (ADR 0002). These checks
 * keep that true:
 *
 * - A request must be addressed to this computer by a loopback name. That
 *   stops another machine on the network, and a web page whose name was
 *   rebound to 127.0.0.1, from using the app.
 * - A request that changes something must say it came from one of the app's
 *   own pages. Next lets a Server Action through when it carries no Origin at
 *   all; this does not.
 */

export interface RequestFacts {
  method: string;
  /** The Host header. */
  host: string | null;
  /** The X-Forwarded-Host header, which Next prefers over Host when present. */
  forwardedHost: string | null;
  /** The Origin header. */
  origin: string | null;
}

const LOOPBACK_HOSTNAMES: readonly string[] = ['localhost', '127.0.0.1', '[::1]'];
const READ_ONLY_METHODS: readonly string[] = ['GET', 'HEAD'];

const NOT_ADDRESSED_HERE = 'This app only answers requests addressed to this computer.';
const NOT_FROM_OWN_PAGE = 'This app only accepts changes from its own pages.';

/** True when a `host[:port]` value names this computer by a loopback name. */
const isLoopbackHost = (host: string): boolean =>
  host !== '' && URL.canParse(`http://${host}`) && LOOPBACK_HOSTNAMES.includes(new URL(`http://${host}`).hostname);

const isLoopbackOrigin = (origin: string): boolean => {
  if (!URL.canParse(origin)) {
    return false;
  }

  const { protocol, hostname } = new URL(origin);

  return (protocol === 'http:' || protocol === 'https:') && LOOPBACK_HOSTNAMES.includes(hostname);
};

/**
 * Says, in plain words, why a request must be refused — or null when it may
 * go ahead.
 */
export const refuseUnlessLocal = ({ method, host, forwardedHost, origin }: RequestFacts): string | null => {
  const addressedHere =
    host !== null && isLoopbackHost(host) && (forwardedHost === null || isLoopbackHost(forwardedHost));

  if (!addressedHere) {
    return NOT_ADDRESSED_HERE;
  }

  if (READ_ONLY_METHODS.includes(method.toUpperCase())) {
    return null;
  }

  return origin !== null && isLoopbackOrigin(origin) ? null : NOT_FROM_OWN_PAGE;
};
