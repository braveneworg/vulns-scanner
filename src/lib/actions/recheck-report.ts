/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

'use server';

import 'server-only';

import { revalidatePath } from 'next/cache';

import { createReportService, type RecheckedReport } from '@/lib/services/ReportService';
import { recheckReportInputSchema } from '@/lib/validation/scan-result';

export type RecheckReportResult = { success: true; data: RecheckedReport } | { success: false; error: string };

const MESSAGES = {
  invalid: 'That is not a saved Report.',
  unreadable: 'That Report could not be read, so it was not re-checked.',
  failed: 'The Report could not be re-checked. Try again.',
} as const;

/**
 * Re-checks a saved Report: its Detected Components are matched against
 * Advisories as they are now, without visiting the Target, and the Report is
 * regenerated in place. The NVD is asked about each component in turn, so it
 * takes a few seconds apiece.
 *
 * It may run while a scan or another re-check does: the lookup keeps the
 * NVD's pace for all of them, so each only takes longer.
 */
export const recheckReport = async (input: unknown): Promise<RecheckReportResult> => {
  const parsedInput = recheckReportInputSchema.safeParse(input);

  if (!parsedInput.success) {
    return { success: false, error: MESSAGES.invalid };
  }

  const { reportId } = parsedInput.data;

  try {
    const rechecked = await createReportService().recheck(reportId);

    if (rechecked === null) {
      return { success: false, error: MESSAGES.unreadable };
    }

    revalidatePath('/');

    return { success: true, data: rechecked };
  } catch {
    // Internal error text can carry local paths, so only a fixed message leaves the server.
    return { success: false, error: MESSAGES.failed };
  }
};
