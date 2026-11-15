import type { Observation, PlainHttpBehaviour } from './Observation';

export type PageLoad = { kind: 'loaded'; observation: Observation } | { kind: 'unreachable'; reason: string };

/**
 * The seam between the scan and the headless browser (ADR 0003). The browser
 * module is the only real implementation; specs pass hand-written Observations.
 * A loader must continue past a certificate problem and record it on the
 * Observation, and must never retry or disguise itself (ADR 0001).
 */
export type PageLoader = (address: string) => Promise<PageLoad>;

/**
 * What came back when the scan asked for the Target's robots.txt. `missing`
 * means the Target has none and asks nothing; `unavailable` means it could not
 * be read, so the scan cannot know what the Target asks.
 */
export type RobotsFile = { status: 'found'; text: string } | { status: 'missing' } | { status: 'unavailable' };

/** `not-read` is for a scan that stopped before it reached the point of following links. */
export type RobotsFileStatus = RobotsFile['status'] | 'not-read';

/** Everything a scan asks of the headless browser. */
export interface ScanBrowser {
  loadPage: PageLoader;
  /** The single permitted request to a path nothing linked to (ADR 0001). */
  readRobotsFile: (target: string) => Promise<RobotsFile>;
  /** Whether a plain-HTTP request for the Target's front page is sent on to HTTPS. */
  checkPlainHttp: (target: string) => Promise<PlainHttpBehaviour>;
}
