/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

export const OUTCOMES = ['Complete', 'Cut Short', 'Blocked', 'Unreachable'] as const;

/**
 * How a scan ended. Only a Complete scan with no Findings may be described as
 * having found nothing.
 */
export type Outcome = (typeof OUTCOMES)[number];

/**
 * The Outcomes of a scan the Target stopped. Such a scan has no result to
 * state: "0 Findings" for one would read as a clean result.
 */
export const STOPPED_EARLY: readonly Outcome[] = ['Blocked', 'Unreachable'];
