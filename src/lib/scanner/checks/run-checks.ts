import type { Check } from '@/lib/scanner/types/Check';
import type { Sighting, WeaknessFinding } from '@/lib/scanner/types/Finding';
import type { Observation } from '@/lib/scanner/types/Observation';
import { SEVERITIES } from '@/lib/scanner/types/Severity';

import { CONTENT_CHECKS } from './content-checks';
import { COOKIE_CHECKS } from './cookie-checks';
import { HEADER_CHECKS } from './header-checks';
import { TRANSPORT_CHECKS } from './transport-checks';

/** The scanner's fixed catalogue of Checks. */
export const CHECK_CATALOGUE: Check[] = [...TRANSPORT_CHECKS, ...HEADER_CHECKS, ...COOKIE_CHECKS, ...CONTENT_CHECKS];

const sightingsOf = ({ examine }: Check, observations: Observation[]): Sighting[] =>
  observations.flatMap((observation) => {
    const evidence = examine(observation);

    return evidence === null ? [] : [{ pageAddress: observation.pageAddress, evidence }];
  });

/**
 * Runs every Check over every Observation. A Weakness seen on several Scanned
 * Pages is one Finding listing those pages. Findings come back most serious
 * first, in catalogue order within a Severity. A Weakness is always Confirmed:
 * the scan observed the thing itself.
 */
export const runChecks = (observations: Observation[], checks: Check[] = CHECK_CATALOGUE): WeaknessFinding[] =>
  checks
    .flatMap((check): WeaknessFinding[] => {
      const sightings = sightingsOf(check, observations);
      const { id: checkId, area, title, severity, explanation, remediation } = check;

      return sightings.length === 0
        ? []
        : [
            {
              kind: 'weakness',
              checkId,
              area,
              title,
              severity,
              confidence: 'Confirmed',
              explanation,
              remediation,
              sightings,
            },
          ];
    })
    .toSorted((first, second) => SEVERITIES.indexOf(first.severity) - SEVERITIES.indexOf(second.severity));
