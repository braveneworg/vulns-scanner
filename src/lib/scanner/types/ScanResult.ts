import type { Finding, Sighting } from './Finding';
import type { Outcome } from './Outcome';
import type { RobotsFileStatus } from './PageLoader';

/**
 * A Detected Component as saved with a scan. Where it was seen is kept so the
 * result can be matched again later, against newer Advisory data.
 */
export interface ComponentVersion {
  name: string;
  version: string;
  sightings: Sighting[];
}

/** Server software a Target announced, and what came of asking the NVD about it. */
export interface ServerSoftwareRecord {
  product: string;
  version: string;
  /** The distribution the banner named, whose packages are patched without a version change. */
  distribution: string | null;
  /**
   * `advisories`: the NVD lists some. `none`: it lists none. `unavailable`: it
   * could not be asked. `not-known`: the scanner has no NVD name for the product.
   */
  lookup: 'advisories' | 'none' | 'unavailable' | 'not-known';
  /** ISO 8601 time the NVD's answer was obtained, or null when there was none. */
  lookedUpAt: string | null;
}

export interface ScannedPage {
  address: string;
}

/**
 * The structured result of one scan. It is saved beside the Report so the
 * Report can be regenerated and scans compared later.
 */
export interface ScanResult {
  enteredAddress: string;
  /** The origin the Entered Address led to, or null when it never answered. */
  target: string | null;
  outcome: Outcome;
  /** Plain-words reason for a Blocked or Unreachable Outcome. */
  outcomeDetail: string | null;
  /** ISO 8601 timestamps. */
  startedAt: string;
  finishedAt: string;
  scannedPages: ScannedPage[];
  findings: Finding[];
  /** The Page Budget this scan ran under. */
  pageBudget: number;
  /** Linked pages the Target's robots.txt asked crawlers to stay out of; none were requested. */
  pagesAskedToAvoid: number;
  /** Linked pages the scan requested that did not load, so were not examined. */
  pagesNotLoaded: number;
  robotsFile: RobotsFileStatus;
  /** Name of the Advisory data used, or null when components were not checked. */
  advisorySource: string | null;
  /** ISO 8601 date that data was current as of. Every Report states it (ADR 0004). */
  advisoriesAsOf: string | null;
  /** When the saved result was last matched against newer Advisory data, or null if never. */
  advisoriesRecheckedAt: string | null;
  /** Script files that were too large or too slow to look inside for bundled libraries. */
  unexaminedScriptCount: number;
  /** Every component the scan identified, whether or not an Advisory matches it. */
  detectedComponents: ComponentVersion[];
  serverSoftware: ServerSoftwareRecord[];
  /** Titles of the Checks this scan ran, for the Coverage Statement. */
  checksPerformed: string[];
}
