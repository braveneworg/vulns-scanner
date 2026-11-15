import { revalidatePath } from 'next/cache';

import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { recheckReport } from './recheck-report';

const { readResult, replace } = vi.hoisted(() => ({ readResult: vi.fn(), replace: vi.fn() }));

vi.mock('next/cache', () => ({ revalidatePath: vi.fn() }));
vi.mock('@/lib/repositories/AdvisoryRepository', () => ({ loadAdvisorySet: vi.fn() }));
vi.mock('@/lib/repositories/ReportRepository', () => ({
  createReportRepository: () => ({ readResult, replace }),
}));

const REPORT_ID = '20261114T100000123Z-example.com';

const savedResult: ScanResult = {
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
  serverSoftware: [],
  detectedComponents: [{ name: 'jquery', version: '3.4.1', sightings: [] }],
  checksPerformed: [],
};

describe('recheckReport', () => {
  beforeEach(() => {
    vi.useFakeTimers({ now: new Date('2027-03-02T09:30:00.000Z') });
    readResult.mockResolvedValue(savedResult);
    replace.mockResolvedValue(undefined);
    vi.mocked(loadAdvisorySet).mockResolvedValue({
      sourceName: 'Retire.js repository',
      asOf: '2027-03-01T00:00:00Z',
      libraries: [
        {
          name: 'jquery',
          signatures: { addressPatterns: [], fileNamePatterns: [], runtimeExpressions: [], contentPatterns: [] },
          advisories: [
            {
              summary: 'XSS',
              severity: 'High',
              identifiers: ['CVE-2027-0001'],
              references: [],
              range: { below: '3.5.0' },
            },
          ],
        },
      ],
    });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('says how many Findings the Report has now and how current the Advisory data is', async () => {
    await expect(recheckReport({ reportId: REPORT_ID })).resolves.toEqual({
      success: true,
      data: { findingCount: 1, advisoriesAsOf: '2027-03-01T00:00:00Z' },
    });
  });

  it('saves the re-checked result and its regenerated Report under the same id', async () => {
    await recheckReport({ reportId: REPORT_ID });

    expect(replace).toHaveBeenCalledExactlyOnceWith(
      REPORT_ID,
      expect.objectContaining({
        advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z',
        findings: [expect.objectContaining({ kind: 'component', component: 'jquery' })],
      }),
      expect.stringContaining('CVE-2027-0001')
    );
  });

  it('refreshes the list of past Reports', async () => {
    await recheckReport({ reportId: REPORT_ID });

    expect(revalidatePath).toHaveBeenCalledExactlyOnceWith('/');
  });

  it.each([{ reportId: '../secret' }, { reportId: 7 }, null])('refuses the malformed request %j', async (input) => {
    await expect(recheckReport(input)).resolves.toEqual({ success: false, error: 'That is not a saved Report.' });
    expect(readResult).not.toHaveBeenCalled();
  });

  it('says so when the Report no longer exists', async () => {
    readResult.mockResolvedValue(null);

    await expect(recheckReport({ reportId: REPORT_ID })).resolves.toEqual({
      success: false,
      error: 'That Report could not be read, so it was not re-checked.',
    });
  });

  it('leaves the saved Report alone and fails plainly when the Advisory data cannot be read', async () => {
    vi.mocked(loadAdvisorySet).mockRejectedValue(new Error('ENOENT /Users/someone/data'));

    await expect(recheckReport({ reportId: REPORT_ID })).resolves.toEqual({
      success: false,
      error: 'The Report could not be re-checked. Try again.',
    });
    expect(replace).not.toHaveBeenCalled();
  });
});
