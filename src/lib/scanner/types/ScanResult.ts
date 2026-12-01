/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { DetectedComponent } from './DetectedComponent';
import type { Finding } from './Finding';
import type { Outcome } from './Outcome';
import type { RobotsFileStatus } from './RobotsFileStatus';
import type { ScannedPage } from './ScannedPage';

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
  /** ISO 8601 date that data was current as of. Every Report states it, so a reader can tell how old it is. */
  advisoriesAsOf: string | null;
  /** When the saved result was last matched against newer Advisory data, or null if never. */
  advisoriesRecheckedAt: string | null;
  /** Script files that were too large or too slow to look inside for bundled libraries. */
  unexaminedScriptCount: number;
  /** Every component the scan identified, however it was identified and whether or not an Advisory covers it. */
  detectedComponents: DetectedComponent[];
  /** Titles of the Checks this scan ran, for the Coverage Statement. */
  checksPerformed: string[];
}
