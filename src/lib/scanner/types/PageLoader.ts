import type { PageLoad } from './PageLoad';

/**
 * The seam between the scan and the headless browser (ADR 0003). The browser
 * module is the only real implementation; specs pass hand-written Observations.
 * A loader must continue past a certificate problem and record it on the
 * Observation, and must never retry or disguise itself (ADR 0001).
 */
export type PageLoader = (address: string) => Promise<PageLoad>;
