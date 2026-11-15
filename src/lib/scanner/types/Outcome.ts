export const OUTCOMES = ['Complete', 'Cut Short', 'Blocked', 'Unreachable'] as const;

/**
 * How a scan ended. Only a Complete scan with no Findings may be described as
 * having found nothing.
 */
export type Outcome = (typeof OUTCOMES)[number];

/**
 * The Outcomes of a scan the Target stopped. Such a scan has no result to
 * state: "0 Findings" for one would read as a clean result.
 */
export const STOPPED_EARLY: readonly Outcome[] = ['Blocked', 'Unreachable'];
