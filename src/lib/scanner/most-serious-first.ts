import { SEVERITIES, type Severity } from '@/lib/scanner/types/Severity';

interface Rated {
  severity: Severity;
}

/** Sorts the more serious of two rated things first. The one place the order of Severities is turned into a sort. */
export const compareSeverity = (first: Rated, second: Rated): number =>
  SEVERITIES.indexOf(first.severity) - SEVERITIES.indexOf(second.severity);

/**
 * Orders Findings, or Advisories, by Severity. Stable, so those of one
 * Severity keep the order they were given in.
 */
export const mostSeriousFirst = <Item extends Rated>(items: Item[]): Item[] => items.toSorted(compareSeverity);
