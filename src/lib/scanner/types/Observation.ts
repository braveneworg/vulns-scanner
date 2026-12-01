/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { CodeSighting } from './CodeSighting';
import type { ContentMatch } from './ContentMatch';
import type { PlainHttpBehaviour } from './PlainHttpBehaviour';
import type { ResponseHeader } from './ResponseHeader';
import type { RuntimeValue } from './RuntimeValue';
import type { SecretSighting } from './SecretSighting';

/**
 * The record of everything a scan saw while loading one Scanned Page. Checks
 * examine Observations, never the live Target (ADR 0003). Every string in here
 * was supplied by the Target and is untrusted.
 */
export interface Observation {
  /** The page's address after redirects. */
  pageAddress: string;
  statusCode: number;
  /** Headers of the page's own response. A name may repeat. */
  responseHeaders: ResponseHeader[];
  /**
   * Set-Cookie values of the redirects that led to the page, for the hops on
   * the page's own origin. The page's own are in `responseHeaders`.
   */
  redirectSetCookies: string[];
  /** Policies the page declares with `<meta http-equiv="Content-Security-Policy">`. */
  metaContentSecurityPolicies: string[];
  /** Addresses of the scripts the page loaded from files, as the browser resolved them. */
  scriptAddresses: string[];
  /** What the running page answered for the expressions the scan asked it to evaluate. Unanswered ones are absent. */
  runtimeValues: RuntimeValue[];
  /** Libraries recognised inside the page's script files, for the patterns the scan asked the browser to look for. */
  contentMatches: ContentMatch[];
  /**
   * Script files that were too large or took too long to look inside. The
   * page's own address stands for its own HTML when that was.
   */
  unexaminedScripts: string[];
  /** Secrets recognised inside the page's script files and its own HTML, masked. */
  secretSightings: SecretSighting[];
  /** Unsafe code recognised inside the page's script files and its own HTML, for the patterns the scan asked the browser to look for. */
  codeSightings: CodeSighting[];
  /** Script files that end by pointing to a source map. */
  sourceMapScripts: string[];
  /** Addresses of scripts loaded from files with no `integrity` attribute. */
  scriptsLackingIntegrity: string[];
  /** Where each form on the page submits to, as the browser resolved it. */
  formActions: string[];
  /** Where each form that asks for a password and is set to submit with GET submits to. */
  passwordFormsUsingGet: string[];
  hasPasswordField: boolean;
  /** The text a visitor sees on the page, cut off at a fixed length. */
  visibleText: string;
  plainHttp: PlainHttpBehaviour;
  /** Where the page's links point, as absolute addresses, in document order. */
  links: string[];
  /** Why the browser distrusted the certificate, or null when it was trusted. */
  certificateProblem: string | null;
  /** True when HTTPS was tried first for this page and the Target did not offer it. */
  httpsUnavailable: boolean;
}
