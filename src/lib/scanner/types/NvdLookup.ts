import type { Advisory } from './AdvisorySet';

/**
 * What came back when the scan asked the NVD which published Advisories cover a
 * product and version. `unavailable` means the question could not be answered,
 * which is not the same as there being none.
 */
export type NvdLookup =
  | { status: 'found'; advisories: Advisory[]; /** ISO 8601 time the answer was obtained. */ lookedUpAt: string }
  | { status: 'unavailable' };

/** The answer when the question could not be asked or was not answered. */
export const LOOKUP_UNAVAILABLE: NvdLookup = { status: 'unavailable' };

export type NvdAdvisoryLookup = (cpeName: string) => Promise<NvdLookup>;
