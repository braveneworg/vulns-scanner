import type { Observation } from './Observation';
import type { Severity } from './Severity';

export const CHECK_AREAS = ['Transport', 'Headers', 'Cookies', 'Page content'] as const;

export type CheckArea = (typeof CHECK_AREAS)[number];

/**
 * A single named rule from the fixed catalogue. `examine` returns the evidence
 * for a Weakness on one Scanned Page, or null when the page does not show it.
 * Evidence is text the Target supplied and is untrusted.
 */
export interface Check {
  id: string;
  area: CheckArea;
  title: string;
  severity: Severity;
  explanation: string;
  remediation: string;
  examine: (observation: Observation) => string[] | null;
}
