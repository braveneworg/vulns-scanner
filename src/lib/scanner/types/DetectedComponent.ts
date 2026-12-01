/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Sighting } from './Finding';
import type { Identification } from './Identification';
import type { NvdLookup } from './NvdLookup';

/**
 * What came of asking the NVD about a Detected Component. `not-known` means
 * the scanner has no NVD name for it, so it did not ask.
 */
export type ComponentNvdLookup = NvdLookup | { status: 'not-known' };

/**
 * Third-party software, at a particular version, that the scan identified from
 * the Target's responses. It is saved with a scan, with where it was seen, so
 * the result can be matched again later against newer Advisory data.
 */
export interface DetectedComponent {
  name: string;
  version: string;
  /** How it was identified, which is what sets the Confidence of its Finding. */
  identifiedFrom: Identification;
  /**
   * The distribution named beside a version the Target reported about itself.
   * A distribution patches its packages without changing the version, so the
   * Report says so. Absent when none was named.
   */
  distribution?: string;
  sightings: Sighting[];
  /**
   * What the NVD listed for this version when the scan asked. It is saved so
   * that a re-check can combine it with newer Retire.js data. Absent until the
   * scan has asked, and from results saved before components were looked up
   * there.
   */
  nvd?: ComponentNvdLookup;
}
