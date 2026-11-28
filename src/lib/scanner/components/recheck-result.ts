import { mostSeriousFirst } from '@/lib/scanner/most-serious-first';
import type { AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { componentFindings } from './detect-components';
import { isServerSoftwareFinding } from './finding-source';

/**
 * Matches a saved scan against Advisory data again, without visiting the
 * Target. The components the scan detected are fixed; which Advisories cover
 * them changes as new ones are published, so component Findings are rebuilt
 * from the newer Retire.js data together with the NVD answer each component
 * carries, and everything the scan itself observed is left as it was. It asks
 * nothing itself: the re-check asks the NVD again before calling it.
 *
 * It cannot find a library the scan did not recognise at the time: that needs
 * a new scan.
 */
export const recheckResult = (result: ScanResult, advisories: AdvisorySet, now: Date): ScanResult => ({
  ...result,
  findings: mostSeriousFirst([
    ...componentFindings(result.detectedComponents, advisories.libraries),
    // Weaknesses are as observed. Server software Findings came from an NVD lookup, not from this data.
    ...result.findings.filter((finding) => finding.kind === 'weakness' || isServerSoftwareFinding(finding)),
  ]),
  advisorySource: advisories.sourceName,
  advisoriesAsOf: advisories.asOf,
  advisoriesRecheckedAt: now.toISOString(),
});
