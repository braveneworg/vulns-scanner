/**
 * What the Target does with a plain-HTTP request for its front page. Recorded
 * on the entry page only; every other Observation says `not-checked`.
 */
export type PlainHttpBehaviour = 'redirects-to-https' | 'served-over-http' | 'unknown' | 'not-checked';
