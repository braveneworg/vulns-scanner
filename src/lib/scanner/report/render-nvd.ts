/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { ComponentNvdLookup } from '@/lib/scanner/types/DetectedComponent';
import type { Identification } from '@/lib/scanner/types/Identification';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { formatScanDate } from './format-scan-time';
import { escapeHtml } from './report-parts';

/**
 * The wording the Coverage Statement uses for what the NVD was asked about a
 * Detected Component and what it answered.
 */

/** NVD asks any service using its API to show this. */
const NVD_NOTICE = 'This product uses data from the NVD API but is not endorsed or certified by the NVD.';

const NVD_LIMIT = 'An Advisory the NVD has not yet analysed cannot be found this way.';

/** What the NVD answered when it was asked about a version, and when. */
export const describeNvdAnswer = (listedAny: boolean, lookedUpAt: string): string => {
  const date = escapeHtml(formatScanDate(lookedUpAt));

  return listedAny
    ? `Advisories found in the NVD on ${date}.`
    : `the NVD listed no Advisories for this version on ${date}.`;
};

/**
 * What the Report says when the NVD gave no answer. A component identified
 * from served code was still matched against the Retire.js data, so it was
 * only not checked "there". One the Target reported was not checked at all.
 */
const describeNoAnswer = (status: 'unavailable' | 'not-known', identifiedFrom: Identification): string => {
  if (identifiedFrom === 'served-code') {
    return status === 'unavailable'
      ? 'the NVD could not be reached, so this version was not checked there.'
      : 'not checked in the NVD, because the scanner has no NVD name for it.';
  }

  return status === 'unavailable'
    ? 'the NVD could not be reached, so this version was not checked.'
    : 'not checked, because the scanner has no NVD name for this product at this version.';
};

/** What came of asking the NVD about one Detected Component. */
export const describeComponentLookup = (lookup: ComponentNvdLookup, identifiedFrom: Identification): string =>
  lookup.status === 'found'
    ? describeNvdAnswer(lookup.advisories.length > 0, lookup.lookedUpAt)
    : describeNoAnswer(lookup.status, identifiedFrom);

/** True when the scan asked the NVD about any Detected Component, whether or not it answered. */
export const askedNvdAboutComponents = ({ detectedComponents }: ScanResult): boolean =>
  detectedComponents.some(({ nvd }) => nvd !== undefined && nvd.status !== 'not-known');

/** True when the NVD answered for any Detected Component, so it was one of the Report's sources. */
export const nvdAnsweredForComponents = ({ detectedComponents }: ScanResult): boolean =>
  detectedComponents.some(({ nvd }) => nvd?.status === 'found');

/** What an NVD lookup cannot return, and the notice the NVD asks for: once, whenever it was asked anything. */
export const renderNvdNotice = (result: ScanResult): string =>
  askedNvdAboutComponents(result)
    ? `<p>${NVD_LIMIT}</p>
  <p>${NVD_NOTICE}</p>`
    : '';
