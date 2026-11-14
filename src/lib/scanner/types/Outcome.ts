export const OUTCOMES = ['Complete', 'Cut Short', 'Blocked', 'Unreachable'] as const;

/**
 * How a scan ended. Only a Complete scan with no Findings may be described as
 * having found nothing.
 */
export type Outcome = (typeof OUTCOMES)[number];
