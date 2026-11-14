import type { Advisory } from './AdvisorySet';
import type { CheckArea } from './Check';
import type { Confidence } from './Confidence';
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
  /** The highest Severity among its Advisories. */
  severity: Severity;
  confidence: Confidence;
  /** Most serious first. */
  advisories: Advisory[];
  sightings: Sighting[];
}

/** One item a scan reports: a Weakness, or a Detected Component with its Advisories. */
export type Finding = WeaknessFinding | ComponentFinding;
