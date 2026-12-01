/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { VersionRange } from '@/lib/scanner/components/version-compare';

import type { Severity } from './Severity';

/** A published record that specific versions of a library contain a known vulnerability. */
export interface Advisory {
  summary: string;
  severity: Severity;
  /** Public identifiers such as `CVE-2020-11023` or `GHSA-…`. */
  identifiers: string[];
  /** Web addresses with more detail, as published with the Advisory. */
  references: string[];
  /** The affected versions, or null when the source says only that the detected version is affected. */
  range: VersionRange | null;
  /** The date CISA listed it as exploited in the wild, when it has. Such Advisories are listed first. */
  knownExploitedSince?: string;
}

/**
 * How a library is recognised. Patterns are regular-expression sources from
 * the advisory data with one capture group for the version; runtime
 * expressions are JavaScript that reads the version from a running page.
 */
export interface LibrarySignatures {
  addressPatterns: string[];
  fileNamePatterns: string[];
  runtimeExpressions: string[];
  /** Patterns for recognisable text inside a library's code, for when it is bundled into another file. */
  contentPatterns: string[];
}

export interface Library {
  name: string;
  signatures: LibrarySignatures;
  advisories: Advisory[];
}

/** One source's local copy of Advisories, with the date every Report must state. */
export interface AdvisorySet {
  sourceName: string;
  /** ISO 8601 date the copy was current as of. */
  asOf: string;
  libraries: Library[];
}
