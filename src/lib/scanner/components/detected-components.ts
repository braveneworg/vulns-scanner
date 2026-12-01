/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { mostSeriousFirst } from '@/lib/scanner/most-serious-first';
import type { Library } from '@/lib/scanner/types/AdvisorySet';
import type { Confidence } from '@/lib/scanner/types/Confidence';
import type { ComponentNvdLookup, DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { ComponentFinding } from '@/lib/scanner/types/Finding';
import type { Identification } from '@/lib/scanner/types/Identification';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';
import type { Observation } from '@/lib/scanner/types/Observation';

import { detectFromSelfReport } from './from-self-report';
import { detectFromServedCode } from './from-served-code';
import { mergeAdvisories } from './merge-advisories';
import { cpeNameOf } from './nvd-names';
import { isVersionInRange } from './version-compare';

export { contentPatternsOf, runtimeExpressionsOf } from './from-served-code';

/**
 * Detected Components, in two steps.
 *
 * `detectComponents` turns Observations into Detected Components. It makes no
 * request: a component is identified from the code the Target served, or from
 * a version the Target reported about itself, and records which.
 *
 * `matchComponents` asks the NVD about each component and builds a Finding for
 * every one that Advisories cover. A scan calls both. A re-check calls only
 * the second, on the components a scan saved, and so covers every one of
 * them, however it was identified.
 */

/**
 * How far a Finding can be trusted follows from how its component was
 * identified, and from nothing else. A version read from served code was
 * observed; one the Target reported about itself is only a claim.
 */
const confidenceIn = (identifiedFrom: Identification): Confidence =>
  identifiedFrom === 'served-code' ? 'Confirmed' : 'Unconfirmed';

const NOT_KNOWN: ComponentNvdLookup = { status: 'not-known' };

/** Every Detected Component the Observations show: those identified from served code, then those the Target reported. */
export const detectComponents = (observations: Observation[], libraries: Library[]): DetectedComponent[] => [
  ...detectFromServedCode(observations, libraries),
  ...detectFromSelfReport(observations),
];

/**
 * The component with what the NVD lists for it now. A component the scanner
 * has no NVD name for is not asked about. An answer the NVD cannot give now
 * does not replace one it gave before: the earlier answer stands, with its
 * own date.
 */
const withNvdAnswer = async (component: DetectedComponent, lookUp: NvdAdvisoryLookup): Promise<DetectedComponent> => {
  const cpeName = cpeNameOf(component);

  if (cpeName === null) {
    return { ...component, nvd: NOT_KNOWN };
  }

  const nvd = await lookUp(cpeName);
  const earlier = component.nvd;

  return { ...component, nvd: nvd.status === 'unavailable' && earlier?.status === 'found' ? earlier : nvd };
};

/**
 * One Finding for a Detected Component that Advisories cover, or none. Never
 * one per Advisory. The Advisories are those the NVD listed, together with
 * those the Retire.js data gives for its version. That data is about
 * libraries, so it is matched only against a component identified from served
 * code.
 */
const findingFor = (
  { name, version, identifiedFrom, distribution, sightings, nvd }: DetectedComponent,
  libraries: Library[]
): ComponentFinding[] => {
  const fromRetire =
    identifiedFrom === 'served-code'
      ? libraries
          .filter((library) => library.name === name)
          .flatMap((library) => library.advisories)
          .filter(({ range }) => range !== null && isVersionInRange(version, range))
      : [];
  // Known exploited first, so the most serious is not always the first listed.
  const advisories = mergeAdvisories(fromRetire, nvd?.status === 'found' ? nvd.advisories : []);
  const [mostSerious] = mostSeriousFirst(advisories);

  return mostSerious === undefined
    ? []
    : [
        {
          kind: 'component',
          component: name,
          version,
          identifiedFrom,
          ...(distribution === undefined ? {} : { distribution }),
          severity: mostSerious.severity,
          confidence: confidenceIn(identifiedFrom),
          advisories,
          sightings,
        },
      ];
};

export interface MatchSources {
  /** The Retire.js data to match libraries against. */
  libraries: Library[];
  /** Asks the NVD about a product and version. It keeps the NVD's pace itself and never rejects. */
  lookUp: NvdAdvisoryLookup;
}

export interface MatchedComponents {
  /** The components, each with what the NVD answered, so that the answer is saved with the scan. */
  components: DetectedComponent[];
  /** One Finding per component that Advisories cover. */
  findings: ComponentFinding[];
}

/**
 * Matches Detected Components against Advisories: asks the NVD about each one
 * it has a name for, and reports those the NVD or the Retire.js data cover.
 * Only a product and a version are ever sent. The components it was given are
 * not altered.
 */
export const matchComponents = async (
  components: DetectedComponent[],
  { libraries, lookUp }: MatchSources
): Promise<MatchedComponents> => {
  const answered: DetectedComponent[] = [];

  for (const component of components) {
    answered.push(await withNvdAnswer(component, lookUp));
  }

  return { components: answered, findings: answered.flatMap((component) => findingFor(component, libraries)) };
};
