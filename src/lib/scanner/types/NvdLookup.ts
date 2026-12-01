/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Advisory } from './AdvisorySet';

/**
 * What came back when the scan asked the NVD which published Advisories cover a
 * product and version. `unavailable` means the question could not be answered,
 * which is not the same as there being none.
 */
export type NvdLookup =
  | { status: 'found'; advisories: Advisory[]; /** ISO 8601 time the answer was obtained. */ lookedUpAt: string }
  | { status: 'unavailable' };

/** The answer when the question could not be asked or was not answered. */
export const LOOKUP_UNAVAILABLE: NvdLookup = { status: 'unavailable' };

/** What a caller may say about one lookup. */
export interface NvdLookupOptions {
  /**
   * Ask the NVD even when a recent answer is kept, as a re-check does so that
   * it finds what was published since. The kept answer still stands in when
   * the NVD cannot be reached.
   */
  afresh?: boolean;
  /**
   * Cancels the lookup. One still waiting to be sent is not sent, and one in
   * flight is abandoned; either way the lookup answers at once with what it
   * has without asking.
   */
  signal?: AbortSignal;
}

/**
 * Asks which Advisories cover a product and version. It never rejects: a
 * question that could not be asked, or was not answered, is `unavailable`.
 * It may be called from anywhere, any number of times at once; the pace the
 * NVD asks for is kept behind it.
 */
export type NvdAdvisoryLookup = (cpeName: string, options?: NvdLookupOptions) => Promise<NvdLookup>;
