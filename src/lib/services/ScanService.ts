import 'server-only';

import { CHECK_CATALOGUE, runChecks } from '@/lib/scanner/checks/run-checks';
import { componentFindings, detectComponents } from '@/lib/scanner/components/detect-components';
import { lookUpComponents } from '@/lib/scanner/components/look-up-components';
import { crawlableLinks } from '@/lib/scanner/crawl/page-links';
import { isCrawlAllowed, parseRobotsRules, type RobotsRules } from '@/lib/scanner/crawl/robots-rules';
import { detectBlock } from '@/lib/scanner/detect-block';
import { mostSeriousFirst } from '@/lib/scanner/most-serious-first';
import { examineServerSoftware } from '@/lib/scanner/server/examine-server-software';
import type { AdvisorySet, Library } from '@/lib/scanner/types/AdvisorySet';
import { LOOKUP_UNAVAILABLE, type NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';
import type { Observation } from '@/lib/scanner/types/Observation';
import type { Outcome } from '@/lib/scanner/types/Outcome';
import type { PageLoad } from '@/lib/scanner/types/PageLoad';
import type { PageLoader } from '@/lib/scanner/types/PageLoader';
import type { PlainHttpBehaviour } from '@/lib/scanner/types/PlainHttpBehaviour';
import type { RobotsFile } from '@/lib/scanner/types/RobotsFile';
import type { ScanBrowser } from '@/lib/scanner/types/ScanBrowser';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';
import type { EntryAddresses } from '@/lib/validation/entered-address';
import { waitFor } from '@/lib/wait-for';

/** The most Scanned Pages in one scan. */
export const PAGE_BUDGET = 25;
const PAUSE_BETWEEN_REQUESTS_MS = 1000;

export interface ScanProgress {
  scannedPages: number;
  pageBudget: number;
}

export interface RunScanOptions {
  entry: EntryAddresses;
  browser: ScanBrowser;
  /** The Advisory data to match components against. Without it, components are not detected. */
  advisories?: AdvisorySet;
  /** Injected so a scan's timestamps are deterministic under test. */
  now?: () => Date;
  /** Waits between requests so the scan does not hammer the Target. Injected so specs do not wait. */
  pause?: (milliseconds: number) => Promise<void>;
  pageBudget?: number;
  /** Cancels the scan between pages and between NVD lookups; the scan then rejects with the signal's reason. */
  signal?: AbortSignal;
  onProgress?: (progress: ScanProgress) => void;
  /**
   * Asks the NVD which Advisories cover a product and version: server software
   * a Target announced, and each Detected Component. Without it, neither is
   * looked up there.
   */
  lookupNvdAdvisories?: NvdAdvisoryLookup;
}

type CrawlOptions = Required<Pick<RunScanOptions, 'browser' | 'pause' | 'pageBudget' | 'onProgress'>> &
  Pick<RunScanOptions, 'signal'>;

/** The parts of a result shared by every scan that ended at its entry page. */
type StoppedAtEntry = Omit<ScanResult, 'target' | 'outcome' | 'outcomeDetail' | 'finishedAt'>;

interface Crawl {
  outcome: Outcome;
  outcomeDetail: string | null;
  observations: Observation[];
  pagesAskedToAvoid: number;
  pagesNotLoaded: number;
}

interface CrawlContext {
  target: string;
  rules: RobotsRules;
  /** Links found but not yet followed, nearest pages first. */
  queue: string[];
  /** Every address already requested or scanned, so no page is requested twice. */
  seen: Set<string>;
  /** Linked pages the Target's robots.txt asks crawlers to stay out of. */
  avoided: Set<string>;
  /** How many linked pages were requested and did not load. */
  notLoaded: number;
  observations: Observation[];
}

const NEVER_TRIED: PageLoad = { kind: 'unreachable', reason: 'No address was tried.' };

/**
 * Tries the entry-page candidates in order and stops at the first that
 * answers. Each is tried once: an address that does not answer is not retried.
 */
const loadEntryPage = async ({ candidates }: EntryAddresses, loadPage: PageLoader): Promise<PageLoad> => {
  let lastLoad: PageLoad = NEVER_TRIED;

  for (const [attempt, candidate] of candidates.entries()) {
    // Candidates are alternatives, not a batch: the next is only tried when this one fails.
    lastLoad = await loadPage(candidate);

    if (lastLoad.kind === 'loaded') {
      // HTTPS is always the first candidate when no scheme was typed, so
      // answering on a later one means the Target did not offer HTTPS.
      return { kind: 'loaded', observation: { ...lastLoad.observation, httpsUnavailable: attempt > 0 } };
    }
  }

  return lastLoad;
};

const withoutFragment = (address: string): string => address.split('#', 1).join('');

const isAllowedByRobots = (rules: RobotsRules, link: string): boolean => {
  const { pathname, search } = new URL(link);

  return isCrawlAllowed(rules, `${pathname}${search}`);
};

/** The next link the scan may follow, or undefined when none is left. */
const takeNextLink = ({ queue, seen, avoided, rules }: CrawlContext): string | undefined => {
  for (let link = queue.shift(); link !== undefined; link = queue.shift()) {
    if (!seen.has(link)) {
      seen.add(link);

      if (isAllowedByRobots(rules, link)) {
        return link;
      }

      avoided.add(link);
    }
  }

  return undefined;
};

/**
 * Decides what a followed link's load means. Returns the reason when the
 * Target blocked the scan; otherwise records the page if it is a new page of
 * the Target, and returns null.
 */
const recordLinkedPage = (context: CrawlContext, load: PageLoad): string | null => {
  // A linked page that does not answer is skipped and counted; only the entry page can make a scan Unreachable.
  if (load.kind === 'unreachable') {
    context.notLoaded += 1;

    return null;
  }

  const { observation } = load;
  const pageAddress = withoutFragment(observation.pageAddress);
  const leftTarget = new URL(pageAddress).origin !== context.target;
  const alreadyScanned = context.observations.some((scanned) => withoutFragment(scanned.pageAddress) === pageAddress);

  if (leftTarget || alreadyScanned) {
    return null;
  }

  const blockReason = detectBlock(observation);

  if (blockReason === null) {
    context.seen.add(pageAddress);
    context.observations.push(observation);
    context.queue.push(...crawlableLinks(observation, context.target));
  }

  return blockReason;
};

const endCrawl = (context: CrawlContext, outcome: Outcome, outcomeDetail: string | null = null): Crawl => ({
  outcome,
  outcomeDetail,
  observations: context.observations,
  pagesAskedToAvoid: context.avoided.size,
  pagesNotLoaded: context.notLoaded,
});

/**
 * Follows links within the Target from the entry page, nearest pages first,
 * until none are left, the Page Budget runs out, or the Target blocks the scan.
 */
const crawlFrom = async (
  context: CrawlContext,
  { browser, pause, pageBudget, signal, onProgress }: CrawlOptions
): Promise<Crawl> => {
  for (;;) {
    onProgress({ scannedPages: context.observations.length, pageBudget });
    signal?.throwIfAborted();

    const link = takeNextLink(context);

    if (link === undefined) {
      return endCrawl(context, 'Complete');
    }

    if (context.observations.length >= pageBudget) {
      // Nothing more is requested, but the links left over are still sorted, so the
      // Coverage Statement counts every page the Target asked crawlers to avoid.
      while (takeNextLink(context) !== undefined);

      return endCrawl(context, 'Cut Short');
    }

    // One request at a time, with a pause between them: a scan is a visitor, not a load test.
    await pause(PAUSE_BETWEEN_REQUESTS_MS);

    const blockReason = recordLinkedPage(context, await browser.loadPage(link));

    if (blockReason !== null) {
      // Told to slow down or refused: stop. No retry (ADR 0001).
      return endCrawl(context, 'Blocked', blockReason);
    }
  }
};

const startCrawlContext = (
  entryObservation: Observation,
  robots: RobotsFile,
  { candidates }: EntryAddresses
): CrawlContext => {
  const target = new URL(entryObservation.pageAddress).origin;

  return {
    target,
    rules: robots.status === 'found' ? parseRobotsRules(robots.text) : [],
    // Without a readable robots.txt the scan cannot know what the Target asks, so it follows nothing.
    queue: robots.status === 'unavailable' ? [] : crawlableLinks(entryObservation, target),
    seen: new Set([...candidates, withoutFragment(entryObservation.pageAddress)]),
    avoided: new Set(),
    notLoaded: 0,
    observations: [entryObservation],
  };
};

type ResolvedOptions = Required<Omit<RunScanOptions, 'signal' | 'advisories'>> &
  Pick<RunScanOptions, 'signal'> &
  AdvisoryFacts;

type AdvisoryFacts = Pick<ScanResult, 'advisorySource' | 'advisoriesAsOf'> & { libraries: Library[] };

const advisoryFacts = (advisories: AdvisorySet | undefined): AdvisoryFacts =>
  advisories === undefined
    ? { libraries: [], advisorySource: null, advisoriesAsOf: null }
    : { libraries: advisories.libraries, advisorySource: advisories.sourceName, advisoriesAsOf: advisories.asOf };

const withDefaults = ({
  now = () => new Date(),
  pause = waitFor,
  pageBudget = PAGE_BUDGET,
  onProgress = () => undefined,
  lookupNvdAdvisories = () => Promise.resolve(LOOKUP_UNAVAILABLE),
  advisories,
  ...given
}: RunScanOptions): ResolvedOptions => ({
  ...given,
  now,
  pause,
  pageBudget,
  onProgress,
  lookupNvdAdvisories,
  ...advisoryFacts(advisories),
});

type Examination = Pick<
  ScanResult,
  | 'outcome'
  | 'outcomeDetail'
  | 'scannedPages'
  | 'findings'
  | 'pagesAskedToAvoid'
  | 'pagesNotLoaded'
  | 'robotsFile'
  | 'detectedComponents'
  | 'unexaminedScriptCount'
  | 'serverSoftware'
  | 'checksPerformed'
>;

/**
 * Once the scan is cancelled, the lookups still to come are not made: each
 * answers at once that the NVD could not be asked, and the scan then rejects.
 */
const unlessCancelled =
  (lookUp: NvdAdvisoryLookup, signal: AbortSignal | undefined): NvdAdvisoryLookup =>
  (cpeName) =>
    signal?.aborted === true ? Promise.resolve(LOOKUP_UNAVAILABLE) : lookUp(cpeName);

/** Crawls the Target from its entry page, then runs component detection and the Checks over what was observed. */
const examineTarget = async (
  scan: ResolvedOptions,
  entryObservation: Observation,
  target: string
): Promise<Examination> => {
  // The entry page is always scanned because the user asked for it directly;
  // robots.txt governs only the links followed from it.
  const robots = await scan.browser.readRobotsFile(target);
  // Asked once, about the Target's front page, and recorded on the entry page. Not knowing is not a Weakness.
  const plainHttp = await scan.browser.checkPlainHttp(target).catch((): PlainHttpBehaviour => 'unknown');
  const crawl = await crawlFrom(startCrawlContext({ ...entryObservation, plainHttp }, robots, scan.entry), scan);
  // One lookup for both, so every request to the NVD goes through the same rate limit.
  const lookUp = unlessCancelled(scan.lookupNvdAdvisories, scan.signal);
  const components = await lookUpComponents(detectComponents(crawl.observations, scan.libraries), lookUp);
  const server = await examineServerSoftware(crawl.observations, lookUp);

  scan.signal?.throwIfAborted();

  return {
    outcome: crawl.outcome,
    outcomeDetail: crawl.outcomeDetail,
    scannedPages: crawl.observations.map(({ pageAddress }) => ({ address: pageAddress })),
    findings: mostSeriousFirst([
      ...componentFindings(components, scan.libraries),
      ...server.findings,
      ...runChecks(crawl.observations),
    ]),
    pagesAskedToAvoid: crawl.pagesAskedToAvoid,
    pagesNotLoaded: crawl.pagesNotLoaded,
    robotsFile: robots.status,
    detectedComponents: components,
    serverSoftware: server.records,
    unexaminedScriptCount: new Set(crawl.observations.flatMap(({ unexaminedScripts }) => unexaminedScripts)).size,
    checksPerformed: CHECK_CATALOGUE.map(({ title }) => title),
  };
};

/**
 * Runs one Passive Scan: loads the entry page, follows links within the
 * Target, detects components, runs the Checks over the Observations and
 * returns the structured result. It never throws for anything the Target does
 * — an address that never answers and a Target that blocks the scan are
 * Outcomes, not errors. It rejects only when cancelled through `signal`.
 */
export const runScan = async (options: RunScanOptions): Promise<ScanResult> => {
  const scan = withDefaults(options);
  const { entry, browser, now, signal } = scan;

  signal?.throwIfAborted();

  const stoppedAtEntry: StoppedAtEntry = {
    enteredAddress: entry.enteredAddress,
    startedAt: now().toISOString(),
    pageBudget: scan.pageBudget,
    scannedPages: [],
    findings: [],
    checksPerformed: [],
    pagesAskedToAvoid: 0,
    pagesNotLoaded: 0,
    robotsFile: 'not-read',
    advisorySource: scan.advisorySource,
    advisoriesAsOf: scan.advisoriesAsOf,
    advisoriesRecheckedAt: null,
    unexaminedScriptCount: 0,
    serverSoftware: [],
    detectedComponents: [],
  };
  const load = await loadEntryPage(entry, browser.loadPage);

  // A cancelled scan has no Outcome: whatever the entry page did after that is not a result.
  signal?.throwIfAborted();

  if (load.kind === 'unreachable') {
    const unreachable = { target: null, outcome: 'Unreachable', outcomeDetail: load.reason } as const;

    return { ...stoppedAtEntry, ...unreachable, finishedAt: now().toISOString() };
  }

  const target = new URL(load.observation.pageAddress).origin;
  const entryBlockReason = detectBlock(load.observation);

  if (entryBlockReason !== null) {
    // The page that refused the scan was not examined, so it is not a Scanned Page.
    const blocked = { target, outcome: 'Blocked', outcomeDetail: entryBlockReason } as const;

    return { ...stoppedAtEntry, ...blocked, finishedAt: now().toISOString() };
  }

  const examination = await examineTarget(scan, load.observation, target);

  return { ...stoppedAtEntry, target, ...examination, finishedAt: now().toISOString() };
};
