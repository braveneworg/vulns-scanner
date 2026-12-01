/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { mostSeriousFirst } from '@/lib/scanner/most-serious-first';
import type { AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { matchComponents } from './detected-components';

export interface RecheckSources {
  /** The Retire.js data as it is now. */
  advisories: AdvisorySet;
  /** Asks the NVD about a product and version, as a re-check wants it asked. */
  lookUp: NvdAdvisoryLookup;
  /** When the re-check is made. */
  now: Date;
}

/**
 * Matches a saved scan against Advisories again, without visiting the Target.
 * The Detected Components the scan saved are fixed; which Advisories cover
 * them changes as new ones are published. So every one of them is matched
 * again, however it was identified, and its Findings are rebuilt. Everything
 * the scan itself observed is left as it was.
 *
 * It cannot find a component the scan did not identify: that needs a new
 * scan.
 */
export const recheckResult = async (
  result: ScanResult,
  { advisories, lookUp, now }: RecheckSources
): Promise<ScanResult> => {
  const { components, findings } = await matchComponents(result.detectedComponents, {
    libraries: advisories.libraries,
    lookUp,
  });

  return {
    ...result,
    detectedComponents: components,
    // Weaknesses are as the scan observed them.
    findings: mostSeriousFirst([...findings, ...result.findings.filter(({ kind }) => kind === 'weakness')]),
    advisorySource: advisories.sourceName,
    advisoriesAsOf: advisories.asOf,
    advisoriesRecheckedAt: now.toISOString(),
  };
};
