import type { Sighting } from './Finding';
import type { NvdLookup } from './NvdLookup';

/**
 * What came of asking the NVD about a Detected Component. `not-known` means
 * the scanner has no NVD name for it, so it did not ask.
 */
export type ComponentNvdLookup = NvdLookup | { status: 'not-known' };

/**
 * Third-party software whose identity and version the scan established from
 * the Target's responses. It is saved with a scan, with where it was seen, so
 * the result can be matched again later against newer Advisory data.
 */
export interface DetectedComponent {
  name: string;
  version: string;
  sightings: Sighting[];
  /**
   * What the NVD listed for this version when the scan asked. It is saved so
   * that a re-check can combine it with newer Retire.js data. Absent until the
   * scan has asked, and from results saved before components were looked up
   * there.
   */
  nvd?: ComponentNvdLookup;
}
