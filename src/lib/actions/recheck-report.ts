'use server';

import 'server-only';

import { revalidatePath } from 'next/cache';

import { z } from 'zod';

import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import { createReportRepository } from '@/lib/repositories/ReportRepository';
import { recheckResult } from '@/lib/scanner/components/recheck-result';
import { renderReport } from '@/lib/scanner/report/render-report';
import { reportIdSchema } from '@/lib/validation/scan-result';

export interface RecheckedReport {
  findingCount: number;
  /** ISO 8601 date the Advisory data used was current as of. */
  advisoriesAsOf: string;
}

export type RecheckReportResult = { success: true; data: RecheckedReport } | { success: false; error: string };

const MESSAGES = {
  invalid: 'That is not a saved Report.',
  unreadable: 'That Report could not be read, so it was not re-checked.',
  failed: 'The Report could not be re-checked. Try again.',
} as const;

const recheckReportSchema = z.object({ reportId: reportIdSchema });

/**
 * Matches a saved scan against the current Advisory data and regenerates its
 * Report in place. The Target is not visited: only the components the scan
 * already detected are looked up again.
 */
export const recheckReport = async (input: unknown): Promise<RecheckReportResult> => {
  const parsedInput = recheckReportSchema.safeParse(input);

  if (!parsedInput.success) {
    return { success: false, error: MESSAGES.invalid };
  }

  const { reportId } = parsedInput.data;

  try {
    const repository = createReportRepository();
    const [saved, advisories] = await Promise.all([repository.readResult(reportId), loadAdvisorySet()]);

    if (saved === null) {
      return { success: false, error: MESSAGES.unreadable };
    }

    const rechecked = recheckResult(saved, advisories, new Date());

    await repository.replace(reportId, rechecked, renderReport(rechecked));
    revalidatePath('/');

    return { success: true, data: { findingCount: rechecked.findings.length, advisoriesAsOf: advisories.asOf } };
  } catch {
    // Internal error text can carry local paths, so only a fixed message leaves the server.
    return { success: false, error: MESSAGES.failed };
  }
};
