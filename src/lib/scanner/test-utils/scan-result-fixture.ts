/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { ScanResult } from '@/lib/scanner/types/ScanResult';

/**
 * The result of a complete scan of example.com that examined one page and
 * identified jQuery 3.4.1 from the code it served, at a time when no Advisory
 * covered it. A spec changes only what it is about.
 */
export const buildScanResult = (overrides: Partial<ScanResult> = {}): ScanResult => ({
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
  detectedComponents: [{ name: 'jquery', version: '3.4.1', identifiedFrom: 'served-code', sightings: [] }],
  checksPerformed: [],
  ...overrides,
});
