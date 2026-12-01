/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

'use server';

import 'server-only';

import { revalidatePath } from 'next/cache';

import { nvdApiKey } from '@/lib/nvd-api-key';
import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import { openBrowserSession } from '@/lib/scanner/browser/browser-session';
import { beginScan, endScan, type ScanHandle } from '@/lib/services/ActiveScanService';
import { createNvdService } from '@/lib/services/NvdService';
import { createReportService } from '@/lib/services/ReportService';
import { runScan } from '@/lib/services/ScanService';
import { type EntryAddresses, parseEnteredAddress, startScanInputSchema } from '@/lib/validation/entered-address';

export interface StartedScan {
  reportId: string;
}

/**
 * `cancelled` is not a failure: the user stopped the scan, and is told so
 * without an error. Every other reason a scan produced no Report is `failed`.
 */
export type StartScanResult =
  { success: true; data: StartedScan } | { success: false; reason: 'cancelled' | 'failed'; error: string };

const failed = (error: string): StartScanResult => ({ success: false, reason: 'failed', error });

const MESSAGES = {
  invalid: 'Enter a web address, for example example.com.',
  busy: 'A scan is already running. Wait for it to finish.',
  cancelled: 'The scan was cancelled.',
  browserMissing:
    'The headless browser is not installed. Run "pnpm exec playwright-core install chromium-headless-shell" and try again.',
  failed: 'The scan could not be completed. Try again.',
} as const;

const scanAndSave = async (entry: EntryAddresses, { signal, reportProgress }: ScanHandle): Promise<StartedScan> => {
  // Read first: a scan that cannot match components should fail before a browser is started.
  const advisories = await loadAdvisorySet();
  const result = await runScan({
    entry,
    openBrowser: openBrowserSession,
    advisories,
    lookupNvdAdvisories: createNvdService({ apiKey: nvdApiKey() }).lookup,
    signal,
    onProgress: reportProgress,
  });

  return { reportId: await createReportService().save(result) };
};

// Internal error text can carry local paths, so only a fixed message leaves the server.
const describeFailure = (error: unknown, { signal }: ScanHandle): StartScanResult => {
  if (signal.aborted) {
    return { success: false, reason: 'cancelled', error: MESSAGES.cancelled };
  }

  const browserMissing = error instanceof Error && error.message.includes("Executable doesn't exist");

  return failed(browserMissing ? MESSAGES.browserMissing : MESSAGES.failed);
};

/**
 * Runs one Passive Scan of the Entered Address and saves its Report. A Target
 * that blocks the scan or never answers is a successful scan with that
 * Outcome; `success: false` means the scan itself did not produce a Report.
 */
export const startScan = async (input: unknown): Promise<StartScanResult> => {
  const parsedInput = startScanInputSchema.safeParse(input);

  if (!parsedInput.success) {
    return failed(MESSAGES.invalid);
  }

  const entry = parseEnteredAddress(parsedInput.data.enteredAddress);

  if (!entry.success) {
    return failed(entry.error);
  }

  const handle = beginScan(entry.data.enteredAddress);

  if (handle === null) {
    return failed(MESSAGES.busy);
  }

  try {
    const data = await scanAndSave(entry.data, handle);

    revalidatePath('/');

    return { success: true, data };
  } catch (error) {
    return describeFailure(error, handle);
  } finally {
    endScan();
  }
};
