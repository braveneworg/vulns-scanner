import { revalidatePath } from 'next/cache';

import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';
import { beginRecheck, beginScan, endRecheck, endScan, isRechecking } from '@/lib/services/ActiveScanService';
import { createNvdService } from '@/lib/services/NvdService';

import { recheckReport } from './recheck-report';

const { readResult, replace } = vi.hoisted(() => ({ readResult: vi.fn(), replace: vi.fn() }));

vi.mock('next/cache', () => ({ revalidatePath: vi.fn() }));
vi.mock('@/lib/repositories/AdvisoryRepository', () => ({ loadAdvisorySet: vi.fn() }));
vi.mock('@/lib/services/NvdService', () => ({ createNvdService: vi.fn() }));
vi.mock('@/lib/repositories/ReportRepository', () => ({
  createReportRepository: () => ({ readResult, replace }),
}));

const REPORT_ID = '20261114T100000123Z-example.com';
const JQUERY_CPE = 'cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*';
const RECHECKED_AT = '2027-03-02T09:30:00.000Z';
const lookupInNvd = vi.fn<NvdAdvisoryLookup>();

const nvdEntry = (id: string): Advisory => ({
  summary: `Description of ${id}.`,
  severity: 'Critical',
  identifiers: [id],
  references: [`https://nvd.nist.gov/vuln/detail/${id}`],
  range: null,
});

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
    lookupInNvd.mockResolvedValue({ status: 'found', advisories: [], lookedUpAt: RECHECKED_AT });
    vi.mocked(createNvdService).mockReturnValue({ lookup: lookupInNvd });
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
    vi.unstubAllEnvs();
    endRecheck();
  });

  it('says how current the Advisory data it was re-checked against is', async () => {
    await expect(recheckReport({ reportId: REPORT_ID })).resolves.toEqual({
      success: true,
      data: { advisoriesAsOf: '2027-03-01T00:00:00Z' },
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

  describe('asking the NVD again', () => {
    const recheckedResult = (): ScanResult => replace.mock.calls[0]?.[1] as ScanResult;

    it('asks about each component the scan detected', async () => {
      await recheckReport({ reportId: REPORT_ID });

      expect(lookupInNvd).toHaveBeenCalledExactlyOnceWith(JQUERY_CPE);
    });

    it('adds an Advisory the NVD has listed since the scan, to the result and to its Report', async () => {
      lookupInNvd.mockResolvedValue({
        status: 'found',
        advisories: [nvdEntry('CVE-2027-0002')],
        lookedUpAt: RECHECKED_AT,
      });

      await recheckReport({ reportId: REPORT_ID });

      expect([
        recheckedResult().findings.flatMap((finding) => (finding.kind === 'component' ? finding.advisories : [])),
        replace.mock.calls[0]?.[2],
      ]).toEqual([
        [
          expect.objectContaining({ identifiers: ['CVE-2027-0002'] }),
          expect.objectContaining({ identifiers: ['CVE-2027-0001'] }),
        ],
        expect.stringContaining('CVE-2027-0002'),
      ]);
    });

    it('keeps what the NVD listed at the scan when it cannot be asked now', async () => {
      const atScan = {
        status: 'found' as const,
        advisories: [nvdEntry('CVE-2026-0001')],
        lookedUpAt: '2026-11-14T10:00:04.000Z',
      };

      readResult.mockResolvedValue({
        ...savedResult,
        detectedComponents: [{ name: 'jquery', version: '3.4.1', sightings: [], nvd: atScan }],
      });
      lookupInNvd.mockResolvedValue({ status: 'unavailable' });

      await recheckReport({ reportId: REPORT_ID });

      expect(recheckedResult().detectedComponents[0]?.nvd).toEqual(atScan);
    });

    it('asks the NVD afresh rather than reuse an answer it gave in the last week', async () => {
      await recheckReport({ reportId: REPORT_ID });

      expect(createNvdService).toHaveBeenCalledWith(expect.objectContaining({ alwaysAsk: true }));
    });

    it('passes on an NVD key set in the environment', async () => {
      vi.stubEnv('NVD_API_KEY', 'placeholder-key');

      await recheckReport({ reportId: REPORT_ID });

      expect(createNvdService).toHaveBeenCalledExactlyOnceWith({ apiKey: 'placeholder-key', alwaysAsk: true });
    });

    it('asks without a key when none is set', async () => {
      vi.stubEnv('NVD_API_KEY', '');

      await recheckReport({ reportId: REPORT_ID });

      expect(createNvdService).toHaveBeenCalledExactlyOnceWith({ apiKey: undefined, alwaysAsk: true });
    });
  });

  it('refreshes the list of past Reports', async () => {
    await recheckReport({ reportId: REPORT_ID });

    expect(revalidatePath).toHaveBeenCalledExactlyOnceWith('/');
  });

  it.each([{ reportId: '../secret' }, { reportId: 7 }, null])('refuses the malformed request %j', async (input) => {
    await expect(recheckReport(input)).resolves.toEqual({ success: false, error: 'That is not a saved Report.' });
    expect(readResult).not.toHaveBeenCalled();
  });

  describe('while a scan is running', () => {
    beforeEach(() => {
      beginScan('example.org');
    });

    afterEach(() => {
      endScan();
    });

    it('refuses, so that the two do not ask the NVD at once', async () => {
      await expect(recheckReport({ reportId: REPORT_ID })).resolves.toEqual({
        success: false,
        error: 'A scan is running. Re-check this Report when it has finished.',
      });
    });

    it('asks the NVD nothing and leaves the Report as it was', async () => {
      await recheckReport({ reportId: REPORT_ID });

      expect([lookupInNvd.mock.calls.length, replace.mock.calls.length]).toEqual([0, 0]);
    });
  });

  describe('while another Report is being re-checked', () => {
    beforeEach(() => {
      beginRecheck();
    });

    it('refuses, so that the two do not ask the NVD at once', async () => {
      await expect(recheckReport({ reportId: REPORT_ID })).resolves.toEqual({
        success: false,
        error: 'Another Report is being re-checked. Try again when it has finished.',
      });
    });

    it('asks the NVD nothing and leaves the Report as it was', async () => {
      await recheckReport({ reportId: REPORT_ID });

      expect([lookupInNvd.mock.calls.length, replace.mock.calls.length]).toEqual([0, 0]);
    });
  });

  describe('the one re-check that may run at a time', () => {
    it('is held while the NVD is asked', async () => {
      const heldWhileAsking: boolean[] = [];

      lookupInNvd.mockImplementation(() => {
        heldWhileAsking.push(isRechecking());

        return Promise.resolve({ status: 'found', advisories: [], lookedUpAt: RECHECKED_AT });
      });

      await recheckReport({ reportId: REPORT_ID });

      expect(heldWhileAsking).toEqual([true]);
    });

    it('is freed once the re-check is done', async () => {
      await recheckReport({ reportId: REPORT_ID });

      expect(isRechecking()).toBe(false);
    });

    it.each([
      ['the Report could not be read', () => readResult.mockResolvedValue(null)],
      ['the re-check failed', () => vi.mocked(loadAdvisorySet).mockRejectedValue(new Error('boom'))],
    ])('is freed when %s', async (_case, goWrong) => {
      goWrong();

      await recheckReport({ reportId: REPORT_ID });

      expect(isRechecking()).toBe(false);
    });

    it('is not taken by a request it refuses as malformed', async () => {
      await recheckReport({ reportId: '../secret' });

      expect(isRechecking()).toBe(false);
    });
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
