/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { CHECK_CATALOGUE } from '@/lib/scanner/checks/run-checks';
import { buildObservation, findingNames, headersWith } from '@/lib/scanner/test-utils/observation-fixture';
import { opening } from '@/lib/scanner/test-utils/opening-browser';
import type { Observation } from '@/lib/scanner/types/Observation';
import type { PageLoad } from '@/lib/scanner/types/PageLoad';
import type { PageLoader } from '@/lib/scanner/types/PageLoader';
import type { ScanBrowser } from '@/lib/scanner/types/ScanBrowser';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';
import { type EntryAddresses, parseEnteredAddress } from '@/lib/validation/entered-address';

import { runScan } from './ScanService';

vi.mock('server-only', () => ({}));

const entryFor = (typed: string): EntryAddresses => {
  const result = parseEnteredAddress(typed);

  if (!result.success) {
    throw new Error(result.error);
  }

  return result.data;
};

const loaded = (observation: Observation): PageLoad => ({ kind: 'loaded', observation });
const unreachable = (reason = 'The connection was refused.'): PageLoad => ({ kind: 'unreachable', reason });

/** A loader that answers from a table of address → load, and is unreachable for anything else. */
const loaderFor = (answers: Record<string, PageLoad>): PageLoader =>
  vi.fn<PageLoader>((address) => Promise.resolve(new Map(Object.entries(answers)).get(address) ?? unreachable()));

const browserWith = (loadPage: PageLoader): ScanBrowser => ({
  loadPage,
  readRobotsFile: () => Promise.resolve({ status: 'missing' }),
  checkPlainHttp: () => Promise.resolve('not-checked'),
});

const TIMES = ['2026-11-14T10:00:00.000Z', '2026-11-14T10:00:05.000Z'];

const scan = (typed: string, loadPage: PageLoader): Promise<ScanResult> => {
  const times = TIMES.map((time) => new Date(time));

  return runScan({
    entry: entryFor(typed),
    openBrowser: opening(browserWith(loadPage)),
    pause: () => Promise.resolve(),
    now: () => times.shift() ?? new Date(Number.NaN),
  });
};

describe('runScan', () => {
  describe('a Target that answers over HTTPS', () => {
    const loadPage = loaderFor({
      'https://example.com/': loaded(
        buildObservation({ pageAddress: 'https://www.example.com/home', headers: headersWith({}, 'Referrer-Policy') })
      ),
    });

    it('ends Complete', async () => {
      await expect(scan('example.com', loadPage)).resolves.toMatchObject({ outcome: 'Complete', outcomeDetail: null });
    });

    it('takes the Target from where redirects landed, not from the Entered Address', async () => {
      await expect(scan('example.com', loadPage)).resolves.toMatchObject({
        enteredAddress: 'example.com',
        target: 'https://www.example.com',
      });
    });

    it('records the entry page as the one Scanned Page', async () => {
      await expect(scan('example.com', loadPage)).resolves.toMatchObject({
        scannedPages: [{ address: 'https://www.example.com/home' }],
      });
    });

    it('reports the Weaknesses the Checks observe', async () => {
      const { findings } = await scan('example.com', loadPage);

      expect(findingNames(findings)).toEqual(['missing-referrer-policy']);
    });

    it('does not go on to try HTTP', async () => {
      const spy = loaderFor({ 'https://example.com/': loaded(buildObservation()) });

      await scan('example.com', spy);

      expect(spy).toHaveBeenCalledExactlyOnceWith('https://example.com/');
    });

    it('records when the scan started and finished', async () => {
      await expect(scan('example.com', loadPage)).resolves.toMatchObject({ startedAt: TIMES[0], finishedAt: TIMES[1] });
    });

    it('records every Check in the catalogue as performed', async () => {
      const { checksPerformed } = await scan('example.com', loadPage);

      expect(checksPerformed).toEqual(CHECK_CATALOGUE.map(({ title }) => title));
    });
  });

  describe('a Target that offers no HTTPS', () => {
    const loadPage = loaderFor({
      'http://example.com/': loaded(buildObservation({ pageAddress: 'http://example.com/' })),
    });

    it('falls back to HTTP and reports the missing HTTPS as a High Finding', async () => {
      const { findings } = await scan('example.com', loadPage);

      expect(findings[0]).toMatchObject({ checkId: 'no-https', severity: 'High' });
    });

    it('still ends Complete', async () => {
      await expect(scan('example.com', loadPage)).resolves.toMatchObject({
        outcome: 'Complete',
        target: 'http://example.com',
      });
    });

    it('does not report missing HTTPS when the user typed http:// and HTTPS was never tried', async () => {
      const { findings } = await scan('http://example.com', loadPage);

      expect(findingNames(findings)).not.toContain('no-https');
    });
  });

  describe('a Target with a certificate problem', () => {
    it('continues past it and reports it as a Critical Finding', async () => {
      const loadPage = loaderFor({
        'https://example.com/': loaded(buildObservation({ certificateProblem: 'The certificate has expired.' })),
      });

      await expect(scan('example.com', loadPage)).resolves.toMatchObject({
        outcome: 'Complete',
        findings: [{ checkId: 'certificate-invalid', severity: 'Critical' }],
      });
    });
  });

  describe('an Entered Address that never answers', () => {
    const loadPage = loaderFor({});

    it('ends Unreachable with the reason and no Target', async () => {
      await expect(scan('example.com', loadPage)).resolves.toMatchObject({
        outcome: 'Unreachable',
        outcomeDetail: 'The connection was refused.',
        target: null,
        scannedPages: [],
        findings: [],
      });
    });

    it('performs no Checks', async () => {
      await expect(scan('example.com', loadPage)).resolves.toMatchObject({ checksPerformed: [] });
    });

    it('tries each scheme once and does not retry', async () => {
      await scan('example.com', loadPage);

      expect(loadPage).toHaveBeenCalledTimes(2);
    });
  });

  describe('defaults and edges', () => {
    afterEach(() => {
      vi.useRealTimers();
    });

    it('stamps the scan with the current time when no clock is injected', async () => {
      vi.useFakeTimers({ now: new Date('2026-11-14T12:00:00.000Z') });

      await expect(
        runScan({ entry: entryFor('example.com'), openBrowser: opening(browserWith(loaderFor({}))) })
      ).resolves.toMatchObject({
        startedAt: '2026-11-14T12:00:00.000Z',
      });
    });

    it('ends Unreachable when there is no address to try', async () => {
      const entry: EntryAddresses = { enteredAddress: 'example.com', candidates: [], schemeTyped: false };

      await expect(runScan({ entry, openBrowser: opening(browserWith(loaderFor({}))) })).resolves.toMatchObject({
        outcome: 'Unreachable',
        outcomeDetail: 'No address was tried.',
      });
    });
  });

  describe('a Target that blocks the scan', () => {
    const loadPage = loaderFor({
      'https://example.com/': loaded(
        buildObservation({ statusCode: 429, headers: headersWith({}, 'Referrer-Policy') })
      ),
    });

    it('ends Blocked with the reason and the Target', async () => {
      await expect(scan('example.com', loadPage)).resolves.toMatchObject({
        outcome: 'Blocked',
        outcomeDetail: expect.stringContaining('429'),
        target: 'https://example.com',
      });
    });

    it('does not examine the page that refused it', async () => {
      await expect(scan('example.com', loadPage)).resolves.toMatchObject({
        scannedPages: [],
        findings: [],
        checksPerformed: [],
      });
    });

    it('stops rather than retrying over HTTP', async () => {
      await scan('example.com', loadPage);

      expect(loadPage).toHaveBeenCalledTimes(1);
    });
  });
});
