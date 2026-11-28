import 'server-only';

import { PAGE_BUDGET, type ScanProgress } from './ScanService';

/**
 * The one scan that may run at a time, and the one re-check. The app is local
 * and single-user (ADR 0002), so this is process memory, not a queue or a
 * database.
 *
 * It is kept on `globalThis` because the Server Action that runs a scan and
 * the route handlers that report on and cancel it are bundled separately, and
 * a module-level variable would give each bundle its own copy.
 */

export interface ActiveScan extends ScanProgress {
  enteredAddress: string;
}

/** What the code running a scan holds: a way to report progress and a signal to stop on. */
export interface ScanHandle {
  signal: AbortSignal;
  reportProgress: (progress: ScanProgress) => void;
}

interface ActiveScanRecord {
  scan: ActiveScan;
  controller: AbortController;
}

interface ActiveScanStore {
  vulnsScannerActiveScan?: ActiveScanRecord;
  vulnsScannerRecheckRunning?: true;
}

const store = globalThis as typeof globalThis & ActiveScanStore;

/** Claims the single scan slot, or returns null when a scan or a re-check is already running. */
export const beginScan = (enteredAddress: string): ScanHandle | null => {
  if (store.vulnsScannerActiveScan !== undefined || store.vulnsScannerRecheckRunning !== undefined) {
    return null;
  }

  const record: ActiveScanRecord = {
    scan: { enteredAddress, scannedPages: 0, pageBudget: PAGE_BUDGET },
    controller: new AbortController(),
  };

  store.vulnsScannerActiveScan = record;

  return {
    signal: record.controller.signal,
    reportProgress: (progress) => {
      record.scan = { ...record.scan, ...progress };
    },
  };
};

/** Frees the slot. Called when the scan has actually stopped, cancelled or not. */
export const endScan = (): void => {
  delete store.vulnsScannerActiveScan;
};

export const getActiveScan = (): ActiveScan | null => store.vulnsScannerActiveScan?.scan ?? null;

/**
 * Asks the running scan to stop. Returns false when there is none. The slot
 * stays taken until the scan ends, so a new scan cannot start over one that is
 * still winding down.
 */
export const cancelActiveScan = (): boolean => {
  const record = store.vulnsScannerActiveScan;

  record?.controller.abort();

  return record !== undefined;
};

/**
 * A re-check asks the NVD about every component, as a scan does. Each paces
 * its own requests, so two at once would ask faster than the NVD allows, and
 * only one of either may run. A re-check is not a scan, so it is not shown as
 * one in progress.
 */

/** Claims the re-check slot, or returns false when a scan or another re-check is running. */
export const beginRecheck = (): boolean => {
  if (store.vulnsScannerActiveScan !== undefined || store.vulnsScannerRecheckRunning !== undefined) {
    return false;
  }

  store.vulnsScannerRecheckRunning = true;

  return true;
};

/** Frees the re-check slot. Called when the re-check has finished, whether or not it succeeded. */
export const endRecheck = (): void => {
  delete store.vulnsScannerRecheckRunning;
};

export const isRechecking = (): boolean => store.vulnsScannerRecheckRunning !== undefined;
