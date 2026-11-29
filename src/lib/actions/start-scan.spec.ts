import { revalidatePath } from 'next/cache';

import { loadAdvisorySet } from '@/lib/repositories/AdvisoryRepository';
import { openBrowserSession } from '@/lib/scanner/browser/browser-session';
import { CODE_PATTERNS } from '@/lib/scanner/checks/code-patterns';
import { SECRET_PATTERNS } from '@/lib/scanner/checks/secret-patterns';
import { buildObservation, headersWith } from '@/lib/scanner/test-utils/observation-fixture';
import type { PageLoad } from '@/lib/scanner/types/PageLoad';
import { beginRecheck, cancelActiveScan, endRecheck, getActiveScan } from '@/lib/services/ActiveScanService';
import { createNvdService } from '@/lib/services/NvdService';

import { startScan } from './start-scan';

const { save } = vi.hoisted(() => ({ save: vi.fn() }));

vi.mock('server-only', () => ({}));
vi.mock('next/cache', () => ({ revalidatePath: vi.fn() }));
vi.mock('@/lib/scanner/browser/browser-session', () => ({ openBrowserSession: vi.fn() }));
vi.mock('@/lib/repositories/AdvisoryRepository', () => ({ loadAdvisorySet: vi.fn() }));
vi.mock('@/lib/services/NvdService', () => ({ createNvdService: vi.fn() }));
vi.mock('@/lib/repositories/ReportRepository', () => ({ createReportRepository: () => ({ save }) }));

const REPORT_ID = '20261114T100000123Z-example.com';
const closeBrowser = vi.fn();
const lookupInNvd = vi.fn();

const loadPage = vi.fn();

const browserAnswering = (load: PageLoad | Promise<PageLoad>): void => {
  loadPage.mockReturnValue(Promise.resolve(load));
  vi.mocked(openBrowserSession).mockResolvedValue({
    loadPage,
    readRobotsFile: () => Promise.resolve({ status: 'missing' }),
    checkPlainHttp: () => Promise.resolve('not-checked'),
    close: closeBrowser,
  });
};

/** Resolves once the scan is under way: its browser is open and a page is being loaded. */
const scanIsLoadingAPage = (): Promise<void> =>
  vi.waitFor(() => {
    expect(loadPage).toHaveBeenCalled();
  });

const page = (): PageLoad => ({
  kind: 'loaded',
  observation: buildObservation({ headers: headersWith({}, 'Referrer-Policy') }),
});

describe('startScan', () => {
  beforeEach(() => {
    save.mockResolvedValue(REPORT_ID);
    lookupInNvd.mockResolvedValue({ status: 'found', advisories: [], lookedUpAt: '2026-11-14T12:00:00.000Z' });
    vi.mocked(createNvdService).mockReturnValue({ lookup: lookupInNvd });
    vi.mocked(loadAdvisorySet).mockResolvedValue({
      sourceName: 'Retire.js repository',
      asOf: '2026-11-11T21:21:53Z',
      libraries: [
        {
          name: 'jquery',
          signatures: {
            addressPatterns: [],
            fileNamePatterns: [],
            runtimeExpressions: ['window.jQuery.fn.jquery'],
            contentPatterns: ['jQuery v(§§version§§)'],
          },
          advisories: [
            { summary: 'XSS', severity: 'High', identifiers: [], references: [], range: { below: '3.5.0' } },
          ],
        },
      ],
    });
    closeBrowser.mockResolvedValue(undefined);
    browserAnswering(page());
  });

  describe('with a valid Entered Address', () => {
    it('returns the saved Report’s id, which is all the form needs to open it', async () => {
      await expect(startScan({ enteredAddress: 'example.com' })).resolves.toEqual({
        success: true,
        data: { reportId: REPORT_ID },
      });
    });

    it('saves the scan result with its rendered Report', async () => {
      await startScan({ enteredAddress: 'example.com' });

      expect(save).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ enteredAddress: 'example.com', target: 'https://example.com' }),
        expect.stringMatching(/^<!doctype html>/)
      );
    });

    it('saves a Report for an Unreachable scan too', async () => {
      browserAnswering({ kind: 'unreachable', reason: 'Nothing answers at that name.' });

      await startScan({ enteredAddress: 'example.com' });

      expect(save).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ outcome: 'Unreachable' }),
        expect.any(String)
      );
    });

    it('has the browser ask each page for the library versions the Advisory data knows how to read', async () => {
      await startScan({ enteredAddress: 'example.com' });

      expect(openBrowserSession).toHaveBeenCalledExactlyOnceWith({
        runtimeExpressions: ['window.jQuery.fn.jquery'],
        contentPatterns: [String.raw`jQuery v([0-9][0-9.a-z_\-]+)`],
        secretPatterns: SECRET_PATTERNS,
        codePatterns: CODE_PATTERNS,
      });
    });

    it('matches components against the Advisory data and records its date in the result', async () => {
      browserAnswering({
        kind: 'loaded',
        observation: buildObservation({ runtimeValues: [{ expression: 'window.jQuery.fn.jquery', value: '3.4.1' }] }),
      });

      await startScan({ enteredAddress: 'example.com' });

      expect(save).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          advisoriesAsOf: '2026-11-11T21:21:53Z',
          findings: [expect.objectContaining({ kind: 'component', component: 'jquery', version: '3.4.1' })],
        }),
        expect.any(String)
      );
    });

    it('asks the NVD about server software the Target announced', async () => {
      browserAnswering({
        kind: 'loaded',
        observation: buildObservation({ headers: headersWith({ Server: 'nginx/1.18.0' }) }),
      });

      await startScan({ enteredAddress: 'example.com' });

      expect(lookupInNvd.mock.calls.map(([cpeName]) => cpeName)).toEqual(['cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*']);
    });

    it('asks the NVD about the components the scan detected, and saves its answer with them', async () => {
      browserAnswering({
        kind: 'loaded',
        observation: buildObservation({ runtimeValues: [{ expression: 'window.jQuery.fn.jquery', value: '3.4.1' }] }),
      });

      await startScan({ enteredAddress: 'example.com' });

      expect([lookupInNvd.mock.calls.map(([cpeName]) => cpeName), save.mock.calls[0]?.[0].detectedComponents]).toEqual([
        ['cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*'],
        [
          expect.objectContaining({
            name: 'jquery',
            version: '3.4.1',
            nvd: expect.objectContaining({ status: 'found' }),
          }),
        ],
      ]);
    });

    it('uses no NVD key when none is set in the environment', async () => {
      vi.stubEnv('NVD_API_KEY', '');

      await startScan({ enteredAddress: 'example.com' });

      expect(createNvdService).toHaveBeenCalledExactlyOnceWith({ apiKey: undefined });
    });

    it('passes on an NVD key set in the environment', async () => {
      vi.stubEnv('NVD_API_KEY', 'placeholder-key');

      await startScan({ enteredAddress: 'example.com' });

      expect(createNvdService).toHaveBeenCalledExactlyOnceWith({ apiKey: 'placeholder-key' });
    });

    it('closes the browser when the scan is over', async () => {
      await startScan({ enteredAddress: 'example.com' });

      expect(closeBrowser).toHaveBeenCalledOnce();
    });

    it('refreshes the list of past Reports', async () => {
      await startScan({ enteredAddress: 'example.com' });

      expect(revalidatePath).toHaveBeenCalledExactlyOnceWith('/');
    });
  });

  describe('with an invalid Entered Address', () => {
    it.each([{ enteredAddress: 'file:///etc/passwd' }, { enteredAddress: 42 }, null, 'example.com'])(
      'refuses %j',
      async (input) => {
        await expect(startScan(input)).resolves.toMatchObject({ success: false });
      }
    );

    it('gives the reason', async () => {
      await expect(startScan({ enteredAddress: 'ftp://example.com' })).resolves.toEqual({
        success: false,
        reason: 'failed',
        error: 'Only http and https addresses can be scanned.',
      });
    });

    it('never starts a browser', async () => {
      await startScan({ enteredAddress: 'file:///etc/passwd' });

      expect(openBrowserSession).not.toHaveBeenCalled();
    });
  });

  describe('one scan at a time', () => {
    it('refuses a second scan while one is running', async () => {
      const { promise, resolve } = Promise.withResolvers<PageLoad>();

      browserAnswering(promise);
      const first = startScan({ enteredAddress: 'example.com' });

      await expect(startScan({ enteredAddress: 'example.org' })).resolves.toEqual({
        success: false,
        reason: 'failed',
        error: 'A scan is already running. Wait for it to finish.',
      });

      resolve(page());
      await first;
    });

    describe('while a Report is being re-checked', () => {
      beforeEach(() => {
        beginRecheck();
      });

      afterEach(() => {
        endRecheck();
      });

      it('refuses, so that the two do not ask the NVD at once', async () => {
        await expect(startScan({ enteredAddress: 'example.com' })).resolves.toEqual({
          success: false,
          reason: 'failed',
          error: 'A Report is being re-checked. Start the scan when it has finished.',
        });
      });

      it('never starts a browser', async () => {
        await startScan({ enteredAddress: 'example.com' });

        expect(openBrowserSession).not.toHaveBeenCalled();
      });
    });

    it('accepts a new scan once the previous one has finished', async () => {
      await startScan({ enteredAddress: 'example.com' });

      await expect(startScan({ enteredAddress: 'example.org' })).resolves.toMatchObject({ success: true });
    });

    it('accepts a new scan after one that failed', async () => {
      vi.mocked(openBrowserSession).mockRejectedValueOnce(new Error('boom'));
      await startScan({ enteredAddress: 'example.com' });

      await expect(startScan({ enteredAddress: 'example.org' })).resolves.toMatchObject({ success: true });
    });
  });

  describe('while a scan runs', () => {
    it('is the active scan, so its progress can be shown', async () => {
      const { promise, resolve } = Promise.withResolvers<PageLoad>();

      browserAnswering(promise);
      const running = startScan({ enteredAddress: ' example.com ' });

      await vi.waitFor(() => {
        expect(getActiveScan()).toMatchObject({ enteredAddress: 'example.com' });
      });

      resolve(page());
      await running;
    });

    it('is no longer the active scan once it finishes', async () => {
      await startScan({ enteredAddress: 'example.com' });

      expect(getActiveScan()).toBeNull();
    });
  });

  describe('when the scan is cancelled', () => {
    const cancelMidScan = async () => {
      const { promise, resolve } = Promise.withResolvers<PageLoad>();

      browserAnswering(promise);
      const running = startScan({ enteredAddress: 'example.com' });

      await scanIsLoadingAPage();
      cancelActiveScan();
      resolve(page());

      return running;
    };

    it('says so, as a cancellation rather than a failure', async () => {
      await expect(cancelMidScan()).resolves.toEqual({
        success: false,
        reason: 'cancelled',
        error: 'The scan was cancelled.',
      });
    });

    it('saves no Report', async () => {
      await cancelMidScan();

      expect(save).not.toHaveBeenCalled();
    });

    it('closes the browser at once, so the page being loaded is abandoned', async () => {
      const { promise, resolve } = Promise.withResolvers<PageLoad>();

      browserAnswering(promise);
      const running = startScan({ enteredAddress: 'example.com' });

      await scanIsLoadingAPage();
      cancelActiveScan();
      const closedBeforeThePageAnswered = closeBrowser.mock.calls.length;

      resolve(page());
      await running;

      expect(closedBeforeThePageAnswered).toBe(1);
    });

    it('lets a new scan start afterwards', async () => {
      await cancelMidScan();
      browserAnswering(page());

      await expect(startScan({ enteredAddress: 'example.org' })).resolves.toMatchObject({ success: true });
    });
  });

  describe('when the scan cannot be run', () => {
    it('explains how to install the browser when it is missing', async () => {
      vi.mocked(openBrowserSession).mockRejectedValue(
        new Error("browserType.launch: Executable doesn't exist at /Users/someone/Library/Caches/ms-playwright/…")
      );

      await expect(startScan({ enteredAddress: 'example.com' })).resolves.toEqual({
        success: false,
        reason: 'failed',
        error:
          'The headless browser is not installed. Run "pnpm exec playwright-core install chromium-headless-shell" and try again.',
      });
    });

    it('fails plainly, before starting a browser, when the Advisory data cannot be read', async () => {
      vi.mocked(loadAdvisorySet).mockRejectedValue(new Error('The Retire.js advisory data could not be read.'));

      await expect(startScan({ enteredAddress: 'example.com' })).resolves.toEqual({
        success: false,
        reason: 'failed',
        error: 'The scan could not be completed. Try again.',
      });
      expect(openBrowserSession).not.toHaveBeenCalled();
    });

    it('returns a plain error without the internal message', async () => {
      save.mockRejectedValue(new Error('EACCES: permission denied, open /Users/someone/reports/x.html'));

      await expect(startScan({ enteredAddress: 'example.com' })).resolves.toEqual({
        success: false,
        reason: 'failed',
        error: 'The scan could not be completed. Try again.',
      });
    });

    it('still closes the browser', async () => {
      save.mockRejectedValue(new Error('disk full'));

      await startScan({ enteredAddress: 'example.com' });

      expect(closeBrowser).toHaveBeenCalledOnce();
    });
  });
});
