/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { SEVERITIES, type Severity } from '@/lib/scanner/types/Severity';

interface Rated {
  severity: Severity;
}

interface Exploitable extends Rated {
  /** The date CISA listed it as exploited in the wild, when it has. */
  knownExploitedSince?: string;
}

/** Sorts the more serious of two rated things first. The one place the order of Severities is turned into a sort. */
export const compareSeverity = (first: Rated, second: Rated): number =>
  SEVERITIES.indexOf(first.severity) - SEVERITIES.indexOf(second.severity);

/**
 * Orders Findings, or Advisories, by Severity. Stable, so those of one
 * Severity keep the order they were given in.
 */
export const mostSeriousFirst = <Item extends Rated>(items: Item[]): Item[] => items.toSorted(compareSeverity);

/** Advisories known to be exploited in the wild come first; the rest, and those among them, follow by Severity. */
export const compareExploitedThenSeverity = (first: Exploitable, second: Exploitable): number =>
  Number(second.knownExploitedSince !== undefined) - Number(first.knownExploitedSince !== undefined) ||
  compareSeverity(first, second);
