/** Most serious first. This order is the order Findings appear in a Report. */
export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Informational'] as const;

export type Severity = (typeof SEVERITIES)[number];
