'use server';

import 'server-only';

import { revalidatePath } from 'next/cache';

import { z } from 'zod';

import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import { createReportRepository } from '@/lib/repositories/ReportRepository';
import { openBrowserSession } from '@/lib/scanner/browser/browser-session';
import { SECRET_PATTERNS } from '@/lib/scanner/checks/secret-patterns';
import { contentPatternsOf, runtimeExpressionsOf } from '@/lib/scanner/components/detect-components';
import { renderReport } from '@/lib/scanner/report/render-report';
import type { Outcome } from '@/lib/scanner/types/Outcome';
import { beginScan, endScan, type ScanHandle } from '@/lib/services/ActiveScanService';
import { createNvdService } from '@/lib/services/NvdService';
import { runScan } from '@/lib/services/ScanService';
import { type EntryAddresses, parseEnteredAddress } from '@/lib/validation/entered-address';

export interface StartedScan {
  reportId: string;
  outcome: Outcome;
  findingCount: number;
}

export type StartScanResult =
  { success: true; data: StartedScan } | { success: false; error: string; cancelled?: true };

const MESSAGES = {
  invalid: 'Enter a web address, for example example.com.',
  busy: 'A scan is already running. Wait for it to finish.',
  cancelled: 'The scan was cancelled.',
  browserMissing:
    'The headless browser is not installed. Run "pnpm exec playwright-core install chromium-headless-shell" and try again.',
  failed: 'The scan could not be completed. Try again.',
} as const;

const startScanSchema = z.object({ enteredAddress: z.string() });

/**
 * An NVD API key is optional: it only raises the rate limit, and a scan must
 * work without one. When set it is a secret, so it lives in the environment.
 */
const nvdApiKey = (): string | undefined => {
  const key = process.env.NVD_API_KEY?.trim();

  return key === undefined || key === '' ? undefined : key;
};

const scanAndSave = async (entry: EntryAddresses, { signal, reportProgress }: ScanHandle): Promise<StartedScan> => {
  // Read first: a scan that cannot match components should fail before a browser is started.
  const advisories = await loadAdvisorySet();
  const session = await openBrowserSession({
    runtimeExpressions: runtimeExpressionsOf(advisories.libraries),
    contentPatterns: contentPatternsOf(advisories.libraries),
    secretPatterns: [...SECRET_PATTERNS],
  });
  // Closing the browser abandons the page being loaded, so a cancelled scan stops at once
  // instead of waiting out a navigation timeout.
  const stopBrowser = (): void => void session.close();

  signal.addEventListener('abort', stopBrowser, { once: true });

  try {
    const result = await runScan({
      entry,
      browser: session,
      advisories,
      lookupServerAdvisories: createNvdService({ apiKey: nvdApiKey() }).lookup,
      signal,
      onProgress: reportProgress,
    });
    const reportId = await createReportRepository().save(result, renderReport(result));

    return { reportId, outcome: result.outcome, findingCount: result.findings.length };
  } finally {
    signal.removeEventListener('abort', stopBrowser);
    await session.close();
  }
};

// Internal error text can carry local paths, so only a fixed message leaves the server.
const describeFailure = (error: unknown, { signal }: ScanHandle): StartScanResult => {
  if (signal.aborted) {
    return { success: false, cancelled: true, error: MESSAGES.cancelled };
  }

  const browserMissing = error instanceof Error && error.message.includes("Executable doesn't exist");

  return { success: false, error: browserMissing ? MESSAGES.browserMissing : MESSAGES.failed };
};

/**
 * Runs one Passive Scan of the Entered Address and saves its Report. A Target
 * that blocks the scan or never answers is a successful scan with that
 * Outcome; `success: false` means the scan itself did not produce a Report.
 */
export const startScan = async (input: unknown): Promise<StartScanResult> => {
  const parsedInput = startScanSchema.safeParse(input);

  if (!parsedInput.success) {
    return { success: false, error: MESSAGES.invalid };
  }

  const entry = parseEnteredAddress(parsedInput.data.enteredAddress);

  if (!entry.success) {
    return entry;
  }

  const handle = beginScan(entry.data.enteredAddress);

  if (handle === null) {
    return { success: false, error: MESSAGES.busy };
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
