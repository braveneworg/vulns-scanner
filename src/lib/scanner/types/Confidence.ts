/** Confirmed Findings are listed ahead of Unconfirmed ones at the same Severity. */
export const CONFIDENCES = ['Confirmed', 'Unconfirmed'] as const;

export type Confidence = (typeof CONFIDENCES)[number];
