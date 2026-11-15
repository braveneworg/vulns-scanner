import type { Observation } from './Observation';

/** What came of asking the browser for one page. */
export type PageLoad = { kind: 'loaded'; observation: Observation } | { kind: 'unreachable'; reason: string };
