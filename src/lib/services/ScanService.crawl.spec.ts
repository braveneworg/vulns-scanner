/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { buildObservation, findingNames, headersWith } from '@/lib/scanner/test-utils/observation-fixture';
import { opening } from '@/lib/scanner/test-utils/opening-browser';
import type { PageLoad } from '@/lib/scanner/types/PageLoad';
import type { PageLoader } from '@/lib/scanner/types/PageLoader';
import type { PlainHttpBehaviour } from '@/lib/scanner/types/PlainHttpBehaviour';
import type { RobotsFile } from '@/lib/scanner/types/RobotsFile';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { PAGE_BUDGET, runScan, type RunScanOptions, type ScanProgress } from './ScanService';

const TARGET = 'https://example.com';
const NO_ROBOTS: RobotsFile = { status: 'missing' };

const page = (
  path: string,
  links: string[] = [],
  overrides: Parameters<typeof buildObservation>[0] = {}
): PageLoad => ({
  kind: 'loaded',
  observation: buildObservation({
    pageAddress: `${TARGET}${path}`,
    links: links.map((link) => (link.startsWith('/') ? `${TARGET}${link}` : link)),
    ...overrides,
  }),
});

/** A Target described as path → the paths that page links to. Anything else does not answer. */
const siteOf = (pages: Record<string, string[]>, extra: Record<string, PageLoad> = {}) => {
  const answers = new Map<string, PageLoad>([
    ...Object.entries(pages).map(([path, links]): [string, PageLoad] => [`${TARGET}${path}`, page(path, links)]),
    ...Object.entries(extra).map(([path, load]): [string, PageLoad] => [`${TARGET}${path}`, load]),
  ]);

  return vi.fn<PageLoader>((address) =>
    Promise.resolve(answers.get(address) ?? { kind: 'unreachable', reason: 'The address refused the connection.' })
  );
};

interface CrawlSetup extends Partial<RunScanOptions> {
  robots?: RobotsFile;
  plainHttp?: PlainHttpBehaviour;
}

const crawl = (
  loadPage: PageLoader,
  { robots = NO_ROBOTS, plainHttp = 'redirects-to-https', ...options }: CrawlSetup = {}
) => {
  const readRobotsFile = vi.fn(() => Promise.resolve(robots));
  const checkPlainHttp = vi.fn(() => Promise.resolve(plainHttp));
  const pause = vi.fn(() => Promise.resolve());
  const result = runScan({
    entry: { enteredAddress: 'example.com', candidates: [`${TARGET}/`], schemeTyped: true },
    openBrowser: opening({ loadPage, readRobotsFile, checkPlainHttp }),
    pause,
    ...options,
  });

  return { result, readRobotsFile, checkPlainHttp, pause };
};

const scannedPaths = ({ scannedPages }: ScanResult): string[] =>
  scannedPages.map(({ address }) => address.replace(TARGET, ''));

const robotsText = (text: string): RobotsFile => ({ status: 'found', text });

describe('runScan crawl', () => {
  describe('following links', () => {
    it('scans the pages the entry page links to, nearest first', async () => {
      const loadPage = siteOf({ '/': ['/a', '/b'], '/a': ['/deep'], '/b': [], '/deep': [] });

      expect(scannedPaths(await crawl(loadPage).result)).toEqual(['/', '/a', '/b', '/deep']);
    });

    it('ends Complete when every linked page has been scanned', async () => {
      const loadPage = siteOf({ '/': ['/a'], '/a': ['/'] });

      await expect(crawl(loadPage).result).resolves.toMatchObject({ outcome: 'Complete', pageBudget: PAGE_BUDGET });
    });

    it('never requests a page twice', async () => {
      const loadPage = siteOf({ '/': ['/a', '/a#top', '/'], '/a': ['/', '/a'] });

      await crawl(loadPage).result;

      expect(loadPage.mock.calls.map(([address]) => address)).toEqual([`${TARGET}/`, `${TARGET}/a`]);
    });

    it('stays within the Target', async () => {
      const loadPage = siteOf({ '/': ['https://other.example/', 'https://www.example.com/', '/a'], '/a': [] });

      expect(scannedPaths(await crawl(loadPage).result)).toEqual(['/', '/a']);
    });

    it('pauses before each request after the first', async () => {
      const { result, pause } = crawl(siteOf({ '/': ['/a', '/b'], '/a': [], '/b': [] }));

      await result;

      expect(pause.mock.calls).toEqual([[1000], [1000]]);
    });

    it('really waits a second between requests when no pause is injected', async () => {
      vi.useFakeTimers();
      const loadPage = siteOf({ '/': ['/a'], '/a': [] });
      const result = runScan({
        entry: { enteredAddress: 'example.com', candidates: [`${TARGET}/`], schemeTyped: true },
        openBrowser: opening({
          loadPage,
          readRobotsFile: () => Promise.resolve(NO_ROBOTS),
          checkPlainHttp: () => Promise.resolve('not-checked'),
        }),
      });

      await vi.advanceTimersByTimeAsync(999);
      const requestsBeforeTheSecondIsUp = loadPage.mock.calls.length;

      await vi.advanceTimersByTimeAsync(1);
      await result;
      vi.useRealTimers();

      expect([requestsBeforeTheSecondIsUp, loadPage.mock.calls.length]).toEqual([1, 2]);
    });

    it('skips a linked page that does not answer and carries on', async () => {
      const loadPage = siteOf({ '/': ['/gone', '/a'], '/a': [] });

      await expect(crawl(loadPage).result).resolves.toMatchObject({
        outcome: 'Complete',
        scannedPages: [{ address: `${TARGET}/` }, { address: `${TARGET}/a` }],
      });
    });

    it('counts the linked pages that did not answer, for the Coverage Statement', async () => {
      const loadPage = siteOf({ '/': ['/gone', '/a', '/gone-too'], '/a': [] });

      await expect(crawl(loadPage).result).resolves.toMatchObject({ pagesNotLoaded: 2 });
    });

    it('counts none when every linked page answered', async () => {
      const loadPage = siteOf({ '/': ['/a'], '/a': [] });

      await expect(crawl(loadPage).result).resolves.toMatchObject({ pagesNotLoaded: 0 });
    });

    it('does not count a link that redirects out of the Target as a Scanned Page', async () => {
      const loadPage = siteOf(
        { '/': ['/out', '/a'], '/a': [] },
        { '/out': { kind: 'loaded', observation: buildObservation({ pageAddress: 'https://other.example/landing' }) } }
      );

      expect(scannedPaths(await crawl(loadPage).result)).toEqual(['/', '/a']);
    });

    it('scans a page once when two links redirect to it', async () => {
      const loadPage = siteOf({ '/': ['/old', '/a'], '/a': [] }, { '/old': page('/a') });

      expect(scannedPaths(await crawl(loadPage).result)).toEqual(['/', '/a']);
    });

    it('reports a Weakness once, listing every Scanned Page that shows it', async () => {
      const bare = { headers: headersWith({}, 'Referrer-Policy') };
      const loadPage = siteOf({}, { '/': page('/', ['/a', '/b'], bare), '/a': page('/a'), '/b': page('/b', [], bare) });
      const { findings } = await crawl(loadPage).result;

      expect(findings).toMatchObject([
        {
          checkId: 'missing-referrer-policy',
          sightings: [{ pageAddress: `${TARGET}/` }, { pageAddress: `${TARGET}/b` }],
        },
      ]);
    });
  });

  describe('the Page Budget', () => {
    const paths = Array.from({ length: 40 }, (_unused, index) => `/p${index}`);
    const bigSite = (): ReturnType<typeof siteOf> =>
      siteOf({ '/': paths, ...Object.fromEntries(paths.map((path) => [path, []])) });

    it('is 25 Scanned Pages', () => {
      expect(PAGE_BUDGET).toBe(25);
    });

    it('stops at the budget and ends Cut Short when links are left unvisited', async () => {
      const result = await crawl(bigSite()).result;

      expect([result.outcome, result.scannedPages.length]).toEqual(['Cut Short', 25]);
    });

    it('requests nothing beyond the budget', async () => {
      const loadPage = bigSite();

      await crawl(loadPage).result;

      expect(loadPage).toHaveBeenCalledTimes(25);
    });

    it('ends Complete when the Target has exactly as many pages as the budget', async () => {
      const loadPage = siteOf({ '/': ['/a', '/b'], '/a': [], '/b': [] });

      await expect(crawl(loadPage, { pageBudget: 3 }).result).resolves.toMatchObject({
        outcome: 'Complete',
        pageBudget: 3,
      });
    });

    it('is not Cut Short by leftover links the Target asks crawlers to avoid', async () => {
      const loadPage = siteOf({ '/': ['/a', '/private'], '/a': [] });
      const robots = robotsText('User-agent: *\nDisallow: /private');

      await expect(crawl(loadPage, { pageBudget: 2, robots }).result).resolves.toMatchObject({ outcome: 'Complete' });
    });
  });

  describe('robots.txt', () => {
    const robots = robotsText('User-agent: *\nDisallow: /private\nDisallow: /admin');

    it('is read from the Target the Entered Address led to', async () => {
      const { result, readRobotsFile } = crawl(siteOf({ '/': [] }));

      await result;

      expect(readRobotsFile).toHaveBeenCalledExactlyOnceWith(TARGET);
    });

    it('keeps the scan out of pages the Target asks crawlers to avoid', async () => {
      const loadPage = siteOf({ '/': ['/private/a', '/a', '/admin'], '/a': [], '/private/a': [], '/admin': [] });

      await crawl(loadPage, { robots }).result;

      expect(loadPage.mock.calls.map(([address]) => address)).toEqual([`${TARGET}/`, `${TARGET}/a`]);
    });

    it('counts the pages it stayed out of, each once', async () => {
      const loadPage = siteOf({ '/': ['/private/a', '/a', '/admin'], '/a': ['/admin', '/private/a'] });

      await expect(crawl(loadPage, { robots }).result).resolves.toMatchObject({
        pagesAskedToAvoid: 2,
        robotsFile: 'found',
      });
    });

    it('still counts off-limits pages among the links a Cut Short scan never reached', async () => {
      const loadPage = siteOf({ '/': ['/a', '/b', '/private/a', '/admin'], '/a': [], '/b': [] });

      await expect(crawl(loadPage, { robots, pageBudget: 2 }).result).resolves.toMatchObject({
        outcome: 'Cut Short',
        pagesAskedToAvoid: 2,
      });
    });

    it('always scans the entry page, because the user asked for it directly', async () => {
      const loadPage = siteOf({ '/': ['/a'], '/a': [] });

      expect(scannedPaths(await crawl(loadPage, { robots: robotsText('User-agent: *\nDisallow: /') }).result)).toEqual([
        '/',
      ]);
    });

    it('follows links freely when the Target has no robots.txt', async () => {
      const loadPage = siteOf({ '/': ['/private'], '/private': [] });

      await expect(crawl(loadPage).result).resolves.toMatchObject({
        robotsFile: 'missing',
        pagesAskedToAvoid: 0,
        scannedPages: [{}, {}],
      });
    });

    it('follows no links when robots.txt could not be read, since it cannot know what the Target asks', async () => {
      const loadPage = siteOf({ '/': ['/a'], '/a': [] });

      await expect(crawl(loadPage, { robots: { status: 'unavailable' } }).result).resolves.toMatchObject({
        robotsFile: 'unavailable',
        scannedPages: [{ address: `${TARGET}/` }],
      });
    });

    it('is not requested when the Entered Address never answers', async () => {
      const { result, readRobotsFile } = crawl(siteOf({}));

      await expect(result).resolves.toMatchObject({
        outcome: 'Unreachable',
        robotsFile: 'not-read',
        pagesAskedToAvoid: 0,
      });
      expect(readRobotsFile).not.toHaveBeenCalled();
    });

    it('is not requested when the entry page blocks the scan', async () => {
      const { result, readRobotsFile } = crawl(siteOf({}, { '/': page('/', [], { statusCode: 403 }) }));

      await expect(result).resolves.toMatchObject({ outcome: 'Blocked', robotsFile: 'not-read' });
      expect(readRobotsFile).not.toHaveBeenCalled();
    });
  });

  describe('plain HTTP', () => {
    it('asks once whether the Target sends plain HTTP on to HTTPS', async () => {
      const { result, checkPlainHttp } = crawl(siteOf({ '/': ['/a'], '/a': [] }));

      await result;

      expect(checkPlainHttp).toHaveBeenCalledExactlyOnceWith(TARGET);
    });

    it('reports a Target that serves plain HTTP, once, against its entry page', async () => {
      const loadPage = siteOf({ '/': ['/a'], '/a': [] });
      const { findings } = await crawl(loadPage, { plainHttp: 'served-over-http' }).result;

      expect(findings).toMatchObject([{ checkId: 'http-not-redirected', sightings: [{ pageAddress: `${TARGET}/` }] }]);
    });

    it('carries on when the question cannot be answered', async () => {
      const { result } = crawl(siteOf({ '/': [] }), {
        openBrowser: opening({
          loadPage: siteOf({ '/': [] }),
          readRobotsFile: () => Promise.resolve(NO_ROBOTS),
          checkPlainHttp: () => Promise.reject(new Error('boom')),
        }),
      });

      await expect(result).resolves.toMatchObject({ outcome: 'Complete', findings: [] });
    });

    it('does not ask when the Entered Address never answers', async () => {
      const { result, checkPlainHttp } = crawl(siteOf({}));

      await result;

      expect(checkPlainHttp).not.toHaveBeenCalled();
    });
  });

  describe('a Target that blocks the scan part-way', () => {
    const blockingSite = (): ReturnType<typeof siteOf> =>
      siteOf(
        { '/': ['/a', '/b', '/c'], '/c': [] },
        {
          '/a': page('/a', [], { headers: headersWith({}, 'Referrer-Policy') }),
          '/b': page('/b', [], { statusCode: 429 }),
        }
      );

    it('ends Blocked with the reason', async () => {
      await expect(crawl(blockingSite()).result).resolves.toMatchObject({
        outcome: 'Blocked',
        outcomeDetail: 'The Target asked the scan to slow down (HTTP 429).',
      });
    });

    it('keeps the pages examined before the block, and their Findings', async () => {
      const result = await crawl(blockingSite()).result;

      expect([scannedPaths(result), findingNames(result.findings)]).toEqual([['/', '/a'], ['missing-referrer-policy']]);
    });

    it('stops there: no retry, no further pages', async () => {
      const loadPage = blockingSite();

      await crawl(loadPage).result;

      expect(loadPage.mock.calls.map(([address]) => address)).toEqual([`${TARGET}/`, `${TARGET}/a`, `${TARGET}/b`]);
    });
  });

  describe('progress and cancelling', () => {
    it('reports progress as each page is scanned', async () => {
      const onProgress = vi.fn<(progress: ScanProgress) => void>();

      await crawl(siteOf({ '/': ['/a'], '/a': [] }), { onProgress }).result;

      expect(onProgress.mock.calls.map(([progress]) => progress)).toEqual([
        { scannedPages: 1, pageBudget: 25 },
        { scannedPages: 2, pageBudget: 25 },
      ]);
    });

    it('stops between pages when the scan is cancelled', async () => {
      const controller = new AbortController();
      const loadPage = siteOf({ '/': ['/a', '/b'], '/a': [], '/b': [] });
      const onProgress = ({ scannedPages }: ScanProgress): void => {
        if (scannedPages === 2) {
          controller.abort();
        }
      };

      await expect(crawl(loadPage, { signal: controller.signal, onProgress }).result).rejects.toMatchObject({
        name: 'AbortError',
      });
      expect(loadPage).toHaveBeenCalledTimes(2);
    });

    it('reports no Outcome for a scan cancelled while its entry page was loading', async () => {
      const controller = new AbortController();
      const loadPage = vi.fn<PageLoader>(() => {
        controller.abort();

        return Promise.resolve({ kind: 'unreachable', reason: 'The page could not be loaded.' });
      });

      await expect(crawl(loadPage, { signal: controller.signal }).result).rejects.toMatchObject({ name: 'AbortError' });
    });

    it('does not start at all when already cancelled', async () => {
      const loadPage = siteOf({ '/': [] });

      await expect(crawl(loadPage, { signal: AbortSignal.abort() }).result).rejects.toMatchObject({
        name: 'AbortError',
      });
      expect(loadPage).not.toHaveBeenCalled();
    });
  });
});
