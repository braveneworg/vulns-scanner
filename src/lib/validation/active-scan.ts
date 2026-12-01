/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { z } from 'zod';

/** The answer of `GET /api/scans/current`: the scan running now, or null. */
export const currentScanResponseSchema = z.object({
  scan: z
    .object({
      enteredAddress: z.string(),
      scannedPages: z.number().int().nonnegative(),
      pageBudget: z.number().int().positive(),
    })
    .nullable(),
});

export type CurrentScan = z.infer<typeof currentScanResponseSchema>['scan'];
