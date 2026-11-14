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
