/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { runChecks } from '@/lib/scanner/checks/run-checks';
import type { WeaknessFinding } from '@/lib/scanner/types/Finding';
import type { Observation } from '@/lib/scanner/types/Observation';

/** The ids of the Checks that report a Weakness on one Observation, for assertions. */
export const findingIds = (observation: Observation): string[] =>
  runChecks([observation]).map(({ checkId }) => checkId);

/** The Finding one Check makes of one Observation, or undefined when it makes none. */
export const findingFor = (observation: Observation, checkId: string): WeaknessFinding | undefined =>
  runChecks([observation]).find((finding) => finding.checkId === checkId);

/** Every line of evidence one Check gives for one Observation. */
export const evidenceFor = (observation: Observation, checkId: string): string[] =>
  runChecks([observation])
    .filter((finding) => finding.checkId === checkId)
    .flatMap(({ sightings }) => sightings.flatMap(({ evidence }) => evidence));
