/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';

/** The NVD when it cannot be asked: whatever answer a component already carries stands. */
export const nvdCannotBeAsked: NvdAdvisoryLookup = () => Promise.resolve({ status: 'unavailable' });

/** The NVD answering, at the given time, that it lists the given Advisories, whatever it is asked about. */
export const nvdListing =
  (lookedUpAt: string) =>
  (...advisories: Advisory[]): NvdAdvisoryLookup =>
  () =>
    Promise.resolve({ status: 'found', advisories, lookedUpAt });
