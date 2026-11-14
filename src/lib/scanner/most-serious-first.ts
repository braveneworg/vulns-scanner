import type { Finding } from '@/lib/scanner/types/Finding';
import { SEVERITIES } from '@/lib/scanner/types/Severity';

/** Orders Findings by Severity. Stable, so Findings of one Severity keep the order they were given in. */
export const mostSeriousFirst = (findings: Finding[]): Finding[] =>
  findings.toSorted((first, second) => SEVERITIES.indexOf(first.severity) - SEVERITIES.indexOf(second.severity));
