import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import { createReportRepository } from '@/lib/repositories/ReportRepository';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { createNvdService } from './NvdService';
import { createReportService } from './ReportService';

/**
 * What the Report service uses when it is given nothing, as the app gives it
 * nothing: the Reports folder, the local Retire.js data, the NVD and the
 * clock. What it does with them is specified in ReportService.spec.ts, with
 * real files; here the three are stand-ins so that nothing is read or asked.
 */

const { readResult, replace, save } = vi.hoisted(() => ({ readResult: vi.fn(), replace: vi.fn(), save: vi.fn() }));

vi.mock('@/lib/repositories/AdvisoryRepository', () => ({ loadAdvisorySet: vi.fn() }));
vi.mock('@/lib/services/NvdService', () => ({ createNvdService: vi.fn() }));
vi.mock('@/lib/repositories/ReportRepository', () => ({
  createReportRepository: vi.fn(() => ({ readResult, replace, save })),
}));

const REPORT_ID = '20261114T100000123Z-example.com';
const lookupInNvd = vi.fn<NvdAdvisoryLookup>();

const saved: ScanResult = {
  enteredAddress: 'example.com',
  target: 'https://example.com',
  outcome: 'Complete',
  outcomeDetail: null,
  startedAt: '2026-11-14T10:00:00.123Z',
  finishedAt: '2026-11-14T10:00:05.000Z',
  scannedPages: [{ address: 'https://example.com/' }],
  findings: [],
  pageBudget: 25,
  pagesAskedToAvoid: 0,
  pagesNotLoaded: 0,
  robotsFile: 'missing',
  advisorySource: 'Retire.js repository',
  advisoriesAsOf: '2026-11-11T21:21:53Z',
  advisoriesRecheckedAt: null,
  unexaminedScriptCount: 0,
  detectedComponents: [{ name: 'jquery', version: '3.4.1', identifiedFrom: 'served-code', sightings: [] }],
  checksPerformed: [],
};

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

  it('keeps Reports where the app reads them from', async () => {
    await createReportService().save(saved);

    expect([vi.mocked(createReportRepository).mock.calls, save.mock.calls.length]).toEqual([[[]], 1]);
  });

  it('re-checks against the local copy of the Retire.js data', async () => {
    await expect(createReportService().recheck(REPORT_ID)).resolves.toEqual({
      advisoriesAsOf: '2027-03-01T00:00:00Z',
    });
  });

  it('asks the NVD, with the key set in the environment', async () => {
    vi.stubEnv('NVD_API_KEY', 'placeholder-key');

    await createReportService().recheck(REPORT_ID);

    expect([vi.mocked(createNvdService).mock.calls, lookupInNvd.mock.calls.length]).toEqual([
      [[{ apiKey: 'placeholder-key' }]],
      1,
    ]);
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
