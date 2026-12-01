/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { beginScan, cancelActiveScan, endScan, getActiveScan } from './ActiveScanService';

describe('ActiveScanService', () => {
  afterEach(() => {
    endScan();
  });

  it('has no active scan to begin with', () => {
    expect(getActiveScan()).toBeNull();
  });

  it('describes the scan once one has begun', () => {
    beginScan('example.com');

    expect(getActiveScan()).toEqual({ enteredAddress: 'example.com', scannedPages: 0, pageBudget: 25 });
  });

  it('hands the new scan a signal that has not been cancelled', () => {
    expect(beginScan('example.com')?.signal.aborted).toBe(false);
  });

  it('refuses to begin a second scan while one is active', () => {
    beginScan('example.com');

    expect(beginScan('example.org')).toBeNull();
  });

  it('leaves the first scan in place when a second is refused', () => {
    beginScan('example.com');
    beginScan('example.org');

    expect(getActiveScan()).toMatchObject({ enteredAddress: 'example.com' });
  });

  it('shows progress as the scan reports it', () => {
    beginScan('example.com')?.reportProgress({ scannedPages: 7, pageBudget: 25 });

    expect(getActiveScan()).toMatchObject({ scannedPages: 7, pageBudget: 25 });
  });

  it('has no active scan after it ends', () => {
    beginScan('example.com');
    endScan();

    expect(getActiveScan()).toBeNull();
  });

  it('allows another scan after the first ends', () => {
    beginScan('example.com');
    endScan();

    expect(beginScan('example.org')).not.toBeNull();
  });

  describe('cancelling', () => {
    it('aborts the active scan’s signal', () => {
      const scan = beginScan('example.com');

      cancelActiveScan();

      expect(scan?.signal.aborted).toBe(true);
    });

    it('aborts with an AbortError, so the scan rejects with one', () => {
      const scan = beginScan('example.com');

      cancelActiveScan();

      expect(scan?.signal.reason).toMatchObject({ name: 'AbortError' });
    });

    it('says whether there was a scan to cancel', () => {
      const withoutScan = cancelActiveScan();

      beginScan('example.com');

      expect([withoutScan, cancelActiveScan()]).toEqual([false, true]);
    });

    it('keeps the scan active until it actually ends, so a new one cannot start over it', () => {
      beginScan('example.com');
      cancelActiveScan();

      expect(beginScan('example.org')).toBeNull();
    });
  });
});
