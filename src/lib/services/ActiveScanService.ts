/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import { PAGE_BUDGET, type ScanProgress } from './ScanService';

/**
 * The one scan that may run at a time. The app runs on its user's own machine
 * for that user alone, so this is process memory, not a queue or a database.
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
}

const store = globalThis as typeof globalThis & ActiveScanStore;

/** Claims the single scan slot, or returns null when a scan is already running. */
export const beginScan = (enteredAddress: string): ScanHandle | null => {
  if (store.vulnsScannerActiveScan !== undefined) {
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
