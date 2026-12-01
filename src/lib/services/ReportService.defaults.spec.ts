/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import { buildScanResult } from '@/lib/scanner/test-utils/scan-result-fixture';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';

import { createNvdService } from './NvdService';
import { createReportService } from './ReportService';

/**
 * What the Report service uses when it is given nothing, as the app gives it
 * nothing: the Reports folder, the local Retire.js data, the NVD and the
 * clock. What it does with them is specified in ReportService.spec.ts, with
 * real files. Here the first three are stand-ins and the clock is held, so
 * that nothing is read, written or asked.
 */

const { readResult, replace, save } = vi.hoisted(() => ({ readResult: vi.fn(), replace: vi.fn(), save: vi.fn() }));

vi.mock('@/lib/repositories/AdvisoryRepository', () => ({ loadAdvisorySet: vi.fn() }));
vi.mock('@/lib/services/NvdService', () => ({ createNvdService: vi.fn() }));
vi.mock('@/lib/repositories/ReportRepository', () => ({
  createReportRepository: () => ({ readResult, replace, save }),
}));

const REPORT_ID = '20261114T100000123Z-example.com';
const lookupInNvd = vi.fn<NvdAdvisoryLookup>();

const saved = buildScanResult({
  detectedComponents: [
    { name: 'jquery', version: '3.4.1', identifiedFrom: 'served-code', sightings: [] },
    { name: 'lodash', version: '4.17.15', identifiedFrom: 'served-code', sightings: [] },
  ],
});

describe('ReportService, given nothing', () => {
  beforeEach(() => {
    vi.useFakeTimers({ now: new Date('2027-03-02T09:30:00.000Z') });
    readResult.mockResolvedValue(saved);
    save.mockResolvedValue(REPORT_ID);
    lookupInNvd.mockResolvedValue({ status: 'unavailable' });
    vi.mocked(createNvdService).mockReturnValue({ lookup: lookupInNvd });
    vi.mocked(loadAdvisorySet).mockResolvedValue({
      sourceName: 'Retire.js repository',
      asOf: '2027-03-01T00:00:00Z',
      libraries: [],
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllEnvs();
  });

  it('keeps Reports in the app’s own Report repository', async () => {
    await createReportService().save(saved);

    expect(save).toHaveBeenCalledExactlyOnceWith(saved, expect.stringMatching(/^<!doctype html>/));
  });

  it('re-checks against the local copy of the Retire.js data', async () => {
    await expect(createReportService().recheck(REPORT_ID)).resolves.toEqual({
      advisoriesAsOf: '2027-03-01T00:00:00Z',
    });
  });

  // One lookup service for the whole re-check, made when the re-check is asked for, with the key as it is then.
  it('asks the NVD about every component through one lookup, with the key set in the environment', async () => {
    vi.stubEnv('NVD_API_KEY', 'placeholder-key');

    await createReportService().recheck(REPORT_ID);

    expect([vi.mocked(createNvdService).mock.calls, lookupInNvd.mock.calls.length]).toEqual([
      [[{ apiKey: 'placeholder-key' }]],
      2,
    ]);
  });

  it('reads the key when a re-check is asked for, not when the service was made', async () => {
    const service = createReportService();

    vi.stubEnv('NVD_API_KEY', 'set-afterwards');
    await service.recheck(REPORT_ID);

    expect(createNvdService).toHaveBeenCalledExactlyOnceWith({ apiKey: 'set-afterwards' });
  });

  it('makes no lookup for a scan it only saves', async () => {
    await createReportService().save(saved);

    expect(createNvdService).not.toHaveBeenCalled();
  });

  it('asks without a key when none is set', async () => {
    vi.stubEnv('NVD_API_KEY', '');

    await createReportService().recheck(REPORT_ID);

    expect(createNvdService).toHaveBeenCalledExactlyOnceWith({ apiKey: undefined });
  });

  it('stamps a re-check with the time it was made', async () => {
    await createReportService().recheck(REPORT_ID);

    expect(replace.mock.calls[0]?.[1]).toMatchObject({ advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z' });
  });
});
