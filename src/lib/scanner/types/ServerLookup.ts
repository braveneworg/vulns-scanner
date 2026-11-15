import type { Advisory } from './AdvisorySet';

/**
 * What came back when the scan asked which published Advisories cover a
 * product and version. `unavailable` means the question could not be answered,
 * which is not the same as there being none.
 */
export type ServerLookup =
  | { status: 'found'; advisories: Advisory[]; /** ISO 8601 time the answer was obtained. */ lookedUpAt: string }
  | { status: 'unavailable' };

/** The answer when the question could not be asked or was not answered. */
export const LOOKUP_UNAVAILABLE: ServerLookup = { status: 'unavailable' };

export type ServerAdvisoryLookup = (cpeName: string) => Promise<ServerLookup>;
