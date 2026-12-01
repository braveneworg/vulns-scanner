/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { revalidatePath } from 'next/cache';

import { beginScan, endScan } from '@/lib/services/ActiveScanService';

import { recheckReport } from './recheck-report';

/**
 * The action checks what it was sent, has the Report service re-check the
 * Report, and says how that went. What a re-check does is the service's own
 * spec (ReportService.spec.ts).
 */

const { recheck } = vi.hoisted(() => ({ recheck: vi.fn() }));

vi.mock('next/cache', () => ({ revalidatePath: vi.fn() }));
vi.mock('@/lib/services/ReportService', () => ({ createReportService: () => ({ recheck }) }));

const REPORT_ID = '20261114T100000123Z-example.com';

describe('recheckReport', () => {
  beforeEach(() => {
    recheck.mockResolvedValue({ advisoriesAsOf: '2027-03-01T00:00:00Z' });
  });

  it('has the Report it was asked about re-checked', async () => {
    await recheckReport({ reportId: REPORT_ID });

    expect(recheck).toHaveBeenCalledExactlyOnceWith(REPORT_ID);
  });

  it('says how current the Advisory data it was re-checked against is', async () => {
    await expect(recheckReport({ reportId: REPORT_ID })).resolves.toEqual({
      success: true,
      data: { advisoriesAsOf: '2027-03-01T00:00:00Z' },
    });
  });

  it('refreshes the list of past Reports', async () => {
    await recheckReport({ reportId: REPORT_ID });

    expect(revalidatePath).toHaveBeenCalledExactlyOnceWith('/');
  });

  it.each([{ reportId: '../secret' }, { reportId: 7 }, null])('refuses the malformed request %j', async (input) => {
    await expect(recheckReport(input)).resolves.toEqual({ success: false, error: 'That is not a saved Report.' });
    expect(recheck).not.toHaveBeenCalled();
  });

  // A scan and a re-check used to refuse each other. The NVD lookup keeps the pace for both now.
  describe('while a scan is running', () => {
    beforeEach(() => {
      beginScan('example.org');
    });

    afterEach(() => {
      endScan();
    });

    it('goes ahead all the same', async () => {
      await expect(recheckReport({ reportId: REPORT_ID })).resolves.toMatchObject({ success: true });
    });
  });

  describe('when the Report no longer exists', () => {
    beforeEach(() => {
      recheck.mockResolvedValue(null);
    });

    it('says so', async () => {
      await expect(recheckReport({ reportId: REPORT_ID })).resolves.toEqual({
        success: false,
        error: 'That Report could not be read, so it was not re-checked.',
      });
    });

    it('does not refresh the list, which has not changed', async () => {
      await recheckReport({ reportId: REPORT_ID });

      expect(revalidatePath).not.toHaveBeenCalled();
    });
  });

  describe('when the re-check fails', () => {
    beforeEach(() => {
      recheck.mockRejectedValue(new Error('ENOENT /Users/someone/data'));
    });

    // Internal error text can carry local paths.
    it('fails plainly, passing on none of what went wrong inside', async () => {
      await expect(recheckReport({ reportId: REPORT_ID })).resolves.toEqual({
        success: false,
        error: 'The Report could not be re-checked. Try again.',
      });
    });

    it('does not refresh the list', async () => {
      await recheckReport({ reportId: REPORT_ID });

      expect(revalidatePath).not.toHaveBeenCalled();
    });
  });
});
