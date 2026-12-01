/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import { nvdApiKey } from '@/lib/nvd-api-key';
import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import { createReportRepository, type ReportRepository } from '@/lib/repositories/ReportRepository';
import { recheckResult } from '@/lib/scanner/components/recheck-result';
import { renderReport } from '@/lib/scanner/report/render-report';
import type { AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { createNvdService } from './NvdService';

/**
 * A Report as it is kept: the document, and beside it the scan's result it
 * was rendered from. Everything that writes one goes through here, and is
 * handed a result only. The document is always the rendering of the result
 * saved beside it, so a caller cannot make the two disagree.
 *
 * Reading a Report, and listing them, needs none of this: the repository is
 * read directly.
 */

export interface RecheckedReport {
  /** ISO 8601 date the Advisory data used was current as of. */
  advisoriesAsOf: string;
}

export interface ReportService {
  /** Renders the Report of a scan and saves it with the result. Answers with the Report's id. */
  save: (result: ScanResult) => Promise<string>;
  /**
   * Re-checks a saved Report: matches the Detected Components the scan saved
   * against Advisories as they are now, without visiting the Target, and
   * replaces the result and the Report in place. The NVD is asked about each
   * component in turn, so this takes a few seconds apiece.
   *
   * Answers null, having written nothing, when there is no such Report or it
   * can no longer be read. Rejects when the Advisory data cannot be read.
   */
  recheck: (reportId: string) => Promise<RecheckedReport | null>;
}

export interface ReportServiceOptions {
  /** Where Reports are kept. */
  reports?: ReportRepository;
  /** Reads the Retire.js data as it is now. */
  loadAdvisories?: () => Promise<AdvisorySet>;
  /** Asks the NVD about a product and version. Left out, the NVD is asked with the key the environment holds. */
  lookUp?: NvdAdvisoryLookup;
  now?: () => Date;
}

export const createReportService = ({
  reports = createReportRepository(),
  loadAdvisories = loadAdvisorySet,
  lookUp,
  now = () => new Date(),
}: ReportServiceOptions = {}): ReportService => ({
  save: async (result) => reports.save(result, renderReport(result)),

  recheck: async (reportId) => {
    const [saved, advisories] = await Promise.all([reports.readResult(reportId), loadAdvisories()]);

    if (saved === null) {
      return null;
    }

    // One lookup for the whole re-check, with the key as it is when the re-check is asked for.
    const askNvd = lookUp ?? createNvdService({ apiKey: nvdApiKey() }).lookup;
    const rechecked = await recheckResult(saved, {
      advisories,
      // Asked afresh, not from a recent kept answer: a re-check is for what was published since.
      lookUp: (cpeName) => askNvd(cpeName, { afresh: true }),
      now: now(),
    });

    await reports.replace(reportId, rechecked, renderReport(rechecked));

    return { advisoriesAsOf: advisories.asOf };
  },
});
