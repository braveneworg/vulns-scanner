/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Confidence } from './Confidence';
import type { Observation } from './Observation';
import type { Severity } from './Severity';

export const CHECK_AREAS = ['Transport', 'Headers', 'Cookies', 'Page content'] as const;

export type CheckArea = (typeof CHECK_AREAS)[number];

/**
 * A single named rule from the fixed catalogue. `examine` returns the evidence
 * for a Weakness on one Scanned Page, or null when the page does not show it.
 * Evidence is text the Target supplied and is untrusted.
 */
export interface Check {
  id: string;
  area: CheckArea;
  title: string;
  severity: Severity;
  /**
   * How directly the Check establishes its Weakness. Left out, it is
   * Confirmed: the Check observes the thing itself. Unconfirmed is for a Check
   * that recognises code which looks like a flaw without running it, so cannot
   * tell whether that code is ever reached.
   */
  confidence?: Confidence;
  explanation: string;
  remediation: string;
  examine: (observation: Observation) => string[] | null;
}
