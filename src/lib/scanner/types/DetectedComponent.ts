import type { Sighting } from './Finding';

/**
 * Third-party software whose identity and version the scan established from
 * the Target's responses. It is saved with a scan, with where it was seen, so
 * the result can be matched again later against newer Advisory data.
 */
export interface DetectedComponent {
  name: string;
  version: string;
  sightings: Sighting[];
}
