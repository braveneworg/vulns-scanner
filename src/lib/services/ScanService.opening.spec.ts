/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { CODE_PATTERNS } from '@/lib/scanner/checks/code-patterns';
import { SECRET_PATTERNS } from '@/lib/scanner/checks/secret-patterns';
import { buildObservation, headersWith } from '@/lib/scanner/test-utils/observation-fixture';
import type { AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { BrowserSearch } from '@/lib/scanner/types/BrowserSearch';
import type { OpenedScanBrowser, OpenScanBrowser } from '@/lib/scanner/types/OpenScanBrowser';
import type { PageLoad } from '@/lib/scanner/types/PageLoad';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { runScan } from './ScanService';

/**
 * A scan opens its own browser: it is handed a way to open one, tells it what
 * to look for, and closes it when the scan ends or is cancelled.
 */

const ENTRY = { enteredAddress: 'example.com', candidates: ['https://example.com/'], schemeTyped: true };

const ADVISORIES: AdvisorySet = {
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
      advisories: [{ summary: 'XSS', severity: 'High', identifiers: [], references: [], range: { below: '3.5.0' } }],
    },
  ],
};

const page = (): PageLoad => ({
  kind: 'loaded',
  observation: buildObservation({ headers: headersWith({}, 'Referrer-Policy') }),
});

describe('runScan, opening its browser', () => {
  let close: ReturnType<typeof vi.fn<OpenedScanBrowser['close']>>;
  let loadPage: ReturnType<typeof vi.fn<OpenedScanBrowser['loadPage']>>;
  let openBrowser: ReturnType<typeof vi.fn<OpenScanBrowser>>;

  /** The browser a scan is handed when it opens one: it loads what `loadPage` says, and `close` records its closing. */
  const browser = (overrides: Partial<OpenedScanBrowser> = {}): OpenedScanBrowser => ({
    loadPage,
    readRobotsFile: () => Promise.resolve({ status: 'missing' }),
    checkPlainHttp: () => Promise.resolve('not-checked'),
    close,
    ...overrides,
  });

  const scan = (options: { advisories?: AdvisorySet; signal?: AbortSignal } = {}): Promise<ScanResult> =>
    runScan({ entry: ENTRY, openBrowser, pause: () => Promise.resolve(), ...options });

  /** Resolves once the scan has its browser and is waiting for a page. */
  const scanIsLoadingAPage = (): Promise<void> =>
    vi.waitFor(() => {
      expect(loadPage).toHaveBeenCalled();
    });

  beforeEach(() => {
    close = vi.fn<OpenedScanBrowser['close']>(() => Promise.resolve());
    loadPage = vi.fn<OpenedScanBrowser['loadPage']>(() => Promise.resolve(page()));
    openBrowser = vi.fn<OpenScanBrowser>(() => Promise.resolve(browser()));
  });

  it('opens one browser for the scan', async () => {
    await scan();

    expect(openBrowser).toHaveBeenCalledOnce();
  });

  describe('telling the browser what to look for', () => {
    const searchGiven = (): BrowserSearch | undefined => openBrowser.mock.calls[0]?.[0];

    it('has it look for what the Advisory data recognises software by and what the Checks report, and no more', async () => {
      await scan({ advisories: ADVISORIES });

      expect(searchGiven()).toEqual({
        runtimeExpressions: ['window.jQuery.fn.jquery'],
        contentPatterns: [String.raw`jQuery v([0-9][0-9.a-z_\-]+)`],
        secretPatterns: SECRET_PATTERNS,
        codePatterns: CODE_PATTERNS,
      });
    });

    it('still has it look for secrets and unsafe code when no Advisory data was given', async () => {
      await scan();

      expect(searchGiven()).toEqual({
        runtimeExpressions: [],
        contentPatterns: [],
        secretPatterns: SECRET_PATTERNS,
        codePatterns: CODE_PATTERNS,
      });
    });

    // What the browser is asked for and what detection then recognises are decided in one place. Were they
    // not, a browser that answered exactly what it was asked would leave detection with nothing, and no error.
    it('recognises a component from what a browser answers when it answers only what it was asked', async () => {
      openBrowser.mockImplementation(({ runtimeExpressions }) =>
        Promise.resolve(
          browser({
            loadPage: () =>
              Promise.resolve({
                kind: 'loaded',
                observation: buildObservation({
                  runtimeValues: runtimeExpressions.map((expression) => ({ expression, value: '3.4.1' })),
                }),
              }),
          })
        )
      );

      await expect(scan({ advisories: ADVISORIES })).resolves.toMatchObject({
        detectedComponents: [{ name: 'jquery', version: '3.4.1' }],
      });
    });
  });

  describe('closing the browser', () => {
    it('closes it when the scan is over', async () => {
      await scan();

      expect(close).toHaveBeenCalledOnce();
    });

    it('closes it when the Target never answered', async () => {
      loadPage.mockResolvedValue({ kind: 'unreachable', reason: 'Nothing answers at that name.' });

      await scan();

      expect(close).toHaveBeenCalledOnce();
    });

    it('closes it when the scan fails part-way', async () => {
      loadPage.mockRejectedValue(new Error('The browser still says it is headless'));

      await scan().catch(() => null);

      expect(close).toHaveBeenCalledOnce();
    });

    // The scan is done by then. Its result is worth more than a tidy exit.
    it('still answers with the result when the browser cannot be closed', async () => {
      close.mockRejectedValue(new Error('Target page, context or browser has been closed'));

      await expect(scan()).resolves.toMatchObject({ outcome: 'Complete' });
    });

    it('lets a scan that has ended be, whatever is done with its cancel signal afterwards', async () => {
      const controller = new AbortController();

      await scan({ signal: controller.signal });
      controller.abort();

      expect(close).toHaveBeenCalledOnce();
    });
  });

  describe('when the scan is cancelled', () => {
    // Closing the browser abandons the page being loaded, so the scan stops without waiting out a navigation.
    it('closes the browser at once, before the page it was loading answers', async () => {
      const controller = new AbortController();
      const answer = Promise.withResolvers<PageLoad>();

      loadPage.mockReturnValue(answer.promise);
      const running = scan({ signal: controller.signal });

      await scanIsLoadingAPage();
      controller.abort();
      const closedBeforeThePageAnswered = close.mock.calls.length;

      answer.resolve(page());
      await running.catch(() => null);

      expect(closedBeforeThePageAnswered).toBe(1);
    });

    it('rejects with the reason it was cancelled for', async () => {
      const controller = new AbortController();
      const reason = new Error('Cancelled by the user.');
      const answer = Promise.withResolvers<PageLoad>();

      loadPage.mockReturnValue(answer.promise);
      const running = scan({ signal: controller.signal });

      await scanIsLoadingAPage();
      controller.abort(reason);
      answer.resolve(page());

      await expect(running).rejects.toBe(reason);
    });

    // Nothing waits for that close, so a failure in it must be caught where it is made.
    it('rejects with that reason all the same when the browser cannot be closed', async () => {
      const controller = new AbortController();
      const reason = new Error('Cancelled by the user.');
      const answer = Promise.withResolvers<PageLoad>();

      close.mockRejectedValue(new Error('Target page, context or browser has been closed'));
      loadPage.mockReturnValue(answer.promise);
      const running = scan({ signal: controller.signal });

      await scanIsLoadingAPage();
      controller.abort(reason);
      answer.resolve(page());

      await expect(running).rejects.toBe(reason);
    });

    it('opens no browser at all for a scan cancelled before it began', async () => {
      await scan({ signal: AbortSignal.abort() }).catch(() => null);

      expect(openBrowser).not.toHaveBeenCalled();
    });

    it('closes a browser that was still being opened when the scan was cancelled', async () => {
      const controller = new AbortController();
      const stillOpening = Promise.withResolvers<OpenedScanBrowser>();

      openBrowser.mockReturnValue(stillOpening.promise);
      const running = scan({ signal: controller.signal });

      controller.abort();
      stillOpening.resolve(browser());
      await running.catch(() => null);

      expect([close.mock.calls.length, loadPage.mock.calls.length]).toEqual([1, 0]);
    });
  });

  describe('when no browser can be opened', () => {
    const notInstalled = new Error("browserType.launch: Executable doesn't exist at /cache/headless_shell");

    beforeEach(() => {
      openBrowser.mockRejectedValue(notInstalled);
    });

    // With no browser there is no scan to give an Outcome to, so this is one of the two things it rejects for.
    it('rejects with what went wrong, for its caller to explain', async () => {
      await expect(scan()).rejects.toBe(notInstalled);
    });
  });
});
