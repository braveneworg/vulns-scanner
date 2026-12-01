/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/** Stable TanStack Query keys. Every query hook takes its key from here. */
export const queryKeys = {
  scans: {
    current: ['scans', 'current'],
  },
} as const;
