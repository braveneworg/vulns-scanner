/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type * as ActiveScanService from '@/lib/services/ActiveScanService';
import { beginScan, cancelActiveScan, endScan, getActiveScan } from '@/lib/services/ActiveScanService';

import { DELETE, GET } from './route';

vi.mock('@/lib/services/ActiveScanService', async (importOriginal) => {
  const actual = await importOriginal<typeof ActiveScanService>();

  return { ...actual, getActiveScan: vi.fn(actual.getActiveScan), cancelActiveScan: vi.fn(actual.cancelActiveScan) };
});

const failOnce = (): never => {
  throw new Error('/Users/someone/project/internal detail');
};

describe('/api/scans/current', () => {
  afterEach(() => {
    endScan();
  });

  describe('GET', () => {
    it('answers with no scan when none is running', async () => {
      const response = GET();

      await expect(response.json()).resolves.toEqual({ scan: null });
    });

    it('describes the running scan and its progress', async () => {
      beginScan('example.com')?.reportProgress({ scannedPages: 4, pageBudget: 25 });

      await expect(GET().json()).resolves.toEqual({
        scan: { enteredAddress: 'example.com', scannedPages: 4, pageBudget: 25 },
      });
    });

    it('is never cached', () => {
      expect(GET().headers.get('Cache-Control')).toBe('no-store');
    });

    it('answers 500 without internal detail when the scan cannot be read', async () => {
      vi.mocked(getActiveScan).mockImplementationOnce(failOnce);

      const response = GET();

      expect([response.status, await response.json()]).toEqual([
        500,
        { error: 'The scan’s progress could not be read.' },
      ]);
    });
  });

  describe('DELETE', () => {
    it('cancels the running scan and answers 204', () => {
      const scan = beginScan('example.com');
      const response = DELETE();

      expect([response.status, scan?.signal.aborted]).toEqual([204, true]);
    });

    it('answers 404 when there is no scan to cancel', () => {
      expect(DELETE().status).toBe(404);
    });

    it('answers 500 without internal detail when the scan cannot be cancelled', async () => {
      vi.mocked(cancelActiveScan).mockImplementationOnce(failOnce);

      const response = DELETE();

      expect([response.status, await response.json()]).toEqual([500, { error: 'The scan could not be cancelled.' }]);
    });
  });
});
