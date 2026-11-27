'use server';

import 'server-only';

import { revalidatePath } from 'next/cache';

import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import { createReportRepository } from '@/lib/repositories/ReportRepository';
import { openBrowserSession } from '@/lib/scanner/browser/browser-session';
import { CODE_PATTERNS } from '@/lib/scanner/checks/code-patterns';
import { SECRET_PATTERNS } from '@/lib/scanner/checks/secret-patterns';
import { contentPatternsOf, runtimeExpressionsOf } from '@/lib/scanner/components/detect-components';
import { renderReport } from '@/lib/scanner/report/render-report';
import { beginScan, endScan, type ScanHandle } from '@/lib/services/ActiveScanService';
import { createNvdService } from '@/lib/services/NvdService';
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
    codePatterns: [...CODE_PATTERNS],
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

    return { reportId };
  } finally {
    signal.removeEventListener('abort', stopBrowser);
    await session.close();
  }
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
