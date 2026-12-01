/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Advisory } from './AdvisorySet';
import type { CheckArea } from './Check';
import type { Confidence } from './Confidence';
import type { Identification } from './Identification';
import type { Severity } from './Severity';

/** One Scanned Page on which a Weakness was observed, with what was seen there. */
export interface Sighting {
  pageAddress: string;
  evidence: string[];
}

export interface WeaknessFinding {
  kind: 'weakness';
  checkId: string;
  area: CheckArea;
  title: string;
  severity: Severity;
  confidence: Confidence;
  explanation: string;
  remediation: string;
  sightings: Sighting[];
}

/** A Detected Component together with every Advisory that matches its version. */
export interface ComponentFinding {
  kind: 'component';
  component: string;
  version: string;
  /** How the component was identified. It is recorded here so that nothing has to work it out from Confidence. */
  identifiedFrom: Identification;
  /** The distribution named beside a version the Target reported about itself, when one was. */
  distribution?: string;
  /** The highest Severity among its Advisories. */
  severity: Severity;
  /** Confirmed when the component was identified from served code; Unconfirmed when the Target reported it. */
  confidence: Confidence;
  /** Most serious first. */
  advisories: Advisory[];
  sightings: Sighting[];
}

/** One item a scan reports: a Weakness, or a Detected Component with its Advisories. */
export type Finding = WeaknessFinding | ComponentFinding;
