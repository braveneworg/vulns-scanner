'use server';

import 'server-only';

import { revalidatePath } from 'next/cache';

import { nvdApiKey } from '@/lib/nvd-api-key';
import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import { createReportRepository } from '@/lib/repositories/ReportRepository';
import { lookUpComponents } from '@/lib/scanner/components/look-up-components';
import { recheckResult } from '@/lib/scanner/components/recheck-result';
import { renderReport } from '@/lib/scanner/report/render-report';
import { beginRecheck, endRecheck, getActiveScan } from '@/lib/services/ActiveScanService';
import { createNvdService } from '@/lib/services/NvdService';
import { recheckReportInputSchema } from '@/lib/validation/scan-result';

export interface RecheckedReport {
  /** ISO 8601 date the Advisory data used was current as of. */
  advisoriesAsOf: string;
}

export type RecheckReportResult = { success: true; data: RecheckedReport } | { success: false; error: string };

const MESSAGES = {
  invalid: 'That is not a saved Report.',
  scanning: 'A scan is running. Re-check this Report when it has finished.',
  rechecking: 'Another Report is being re-checked. Try again when it has finished.',
  unreadable: 'That Report could not be read, so it was not re-checked.',
  failed: 'The Report could not be re-checked. Try again.',
} as const;

/**
 * Matches a saved scan against the current Advisory data and regenerates its
 * Report in place. The Target is not visited: only the components the scan
 * already detected are looked up again, in the local Retire.js data and in the
 * NVD, which is asked about each one in turn and so takes a few seconds apiece.
 * Server software the Target announced is not looked up again.
 *
 * It refuses while a scan or another re-check is running. Each paces its own
 * requests to the NVD, and together they would ask faster than the NVD
 * allows, losing answers from both.
 */
export const recheckReport = async (input: unknown): Promise<RecheckReportResult> => {
  const parsedInput = recheckReportInputSchema.safeParse(input);

  if (!parsedInput.success) {
    return { success: false, error: MESSAGES.invalid };
  }

  if (getActiveScan() !== null) {
    return { success: false, error: MESSAGES.scanning };
  }

  if (!beginRecheck()) {
    return { success: false, error: MESSAGES.rechecking };
  }

  const { reportId } = parsedInput.data;

  try {
    const repository = createReportRepository();
    const [saved, advisories] = await Promise.all([repository.readResult(reportId), loadAdvisorySet()]);

    if (saved === null) {
      return { success: false, error: MESSAGES.unreadable };
    }

    const { lookup } = createNvdService({ apiKey: nvdApiKey() });
    // Asked afresh, not from a recent local copy: a re-check is for what was published since.
    // An answer the NVD cannot give now leaves the one from the scan in place.
    const detectedComponents = await lookUpComponents(saved.detectedComponents, (cpeName) =>
      lookup(cpeName, { afresh: true })
    );
    const rechecked = recheckResult({ ...saved, detectedComponents }, advisories, new Date());

    await repository.replace(reportId, rechecked, renderReport(rechecked));
    revalidatePath('/');

    return { success: true, data: { advisoriesAsOf: advisories.asOf } };
  } catch {
    // Internal error text can carry local paths, so only a fixed message leaves the server.
    return { success: false, error: MESSAGES.failed };
  } finally {
    endRecheck();
  }
};
