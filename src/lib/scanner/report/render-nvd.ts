import type { ComponentNvdLookup } from '@/lib/scanner/types/DetectedComponent';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { formatScanDate } from './format-scan-time';
import { escapeHtml } from './report-parts';

/**
 * The wording the Coverage Statement uses for what the NVD was asked and what
 * it answered. Server software and Detected Components are both looked up
 * there, and the Report says the same things about both.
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

/** What came of asking the NVD about one Detected Component. */
export const describeComponentLookup = (lookup: ComponentNvdLookup): string => {
  if (lookup.status === 'found') {
    return describeNvdAnswer(lookup.advisories.length > 0, lookup.lookedUpAt);
  }

  // Unlike server software, the component was still matched against the Retire.js data.
  return lookup.status === 'unavailable'
    ? 'the NVD could not be reached, so this version was not checked there.'
    : 'not checked in the NVD, because the scanner has no NVD name for it.';
};

/** True when the scan asked the NVD about any Detected Component, whether or not it answered. */
export const askedNvdAboutComponents = ({ detectedComponents }: ScanResult): boolean =>
  detectedComponents.some(({ nvd }) => nvd !== undefined && nvd.status !== 'not-known');

/** True when the NVD answered for any Detected Component, so it was one of the Report's sources. */
export const nvdAnsweredForComponents = ({ detectedComponents }: ScanResult): boolean =>
  detectedComponents.some(({ nvd }) => nvd?.status === 'found');

const askedNvdAboutServerSoftware = ({ serverSoftware }: ScanResult): boolean =>
  serverSoftware.some(({ lookup }) => lookup !== 'not-known');

/** What an NVD lookup cannot return, and the notice the NVD asks for: once, whenever it was asked anything. */
export const renderNvdNotice = (result: ScanResult): string =>
  askedNvdAboutComponents(result) || askedNvdAboutServerSoftware(result)
    ? `<p>${NVD_LIMIT}</p>
  <p>${NVD_NOTICE}</p>`
    : '';
