/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import type { Finding, Sighting } from '@/lib/scanner/types/Finding';

/**
 * Everything in a ScanResult that came from the Target — addresses, header
 * values, evidence — is untrusted. Every value passes through `escapeHtml`
 * before it reaches the document, nothing is ever written into an attribute
 * or turned into a link, and the document's own Content-Security-Policy
 * forbids scripts and network loads as a second line of defence.
 */
export const escapeHtml = (text: string): string =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

const renderSighting = ({ pageAddress, evidence }: Sighting): string => `
    <li>
      <span class="address">${escapeHtml(pageAddress)}</span>
      ${evidence.map((line) => `<code>${escapeHtml(line)}</code>`).join('\n      ')}
    </li>`;

/** Where a Finding was seen, or nothing for one whose sightings were not saved with it. */
const renderSightings = (sightings: Sighting[]): string =>
  sightings.length === 0
    ? ''
    : `
  <h4>Seen on</h4>
  <ul class="sightings">${sightings.map(renderSighting).join('')}
  </ul>`;

/** The facts line of an Advisory: its identifiers, then whatever is known about exploitation and a fix. */
const advisoryFacts = ({ identifiers, range, knownExploitedSince }: Advisory): string =>
  [
    identifiers.join(', '),
    knownExploitedSince === undefined ? '' : `Known to be exploited since ${knownExploitedSince}`,
    range === null ? '' : `Fixed in ${range.below}`,
  ]
    .filter((fact) => fact !== '')
    .join(' ');

const renderAdvisory = (advisory: Advisory): string => `
    <li class="severity-${advisory.severity.toLowerCase()}">
      <span class="severity">${advisory.severity}</span> ${escapeHtml(advisory.summary)}
      <span class="advisory-facts">${escapeHtml(advisoryFacts(advisory))}</span>
      ${advisory.references.map((reference) => `<span class="address">${escapeHtml(reference)}</span>`).join('\n      ')}
    </li>`;

/** A banner such as `Apache/2.4.41` can match a hundred Advisories; the first ones matter most. */
const MAX_ADVISORIES_IN_VIEW = 20;

const renderAdvisoryItems = (
  advisories: Advisory[]
): string => `<ul class="advisories">${advisories.map(renderAdvisory).join('')}
  </ul>`;

/**
 * Every Advisory of a Finding, in the order given. A Finding carries every
 * Advisory that matches, so none is left out: past the first few, the rest are
 * folded away under a count, which needs no script to open.
 */
export const renderAdvisoryList = (advisories: Advisory[]): string => {
  const folded = advisories.slice(MAX_ADVISORIES_IN_VIEW);
  const inView = renderAdvisoryItems(advisories.slice(0, MAX_ADVISORIES_IN_VIEW));

  return folded.length === 0
    ? inView
    : `${inView}
  <details>
    <summary>${folded.length} more ${folded.length === 1 ? 'Advisory' : 'Advisories'}</summary>
    ${renderAdvisoryItems(folded)}
  </details>`;
};

interface FindingArticle extends Pick<Finding, 'severity' | 'confidence' | 'sightings'> {
  /** Already escaped. */
  heading: string;
  /** The Check's area, or `Component`. */
  area: string;
  /** The paragraphs between the labels and where it was seen. Already escaped. */
  body: string;
}

/** The frame every Finding is shown in: heading, labels, body, then where it was seen. */
export const renderFindingArticle = ({
  heading,
  severity,
  confidence,
  area,
  body,
  sightings,
}: FindingArticle): string => `
<article class="finding severity-${severity.toLowerCase()}">
  <h3>${heading}</h3>
  <p class="labels"><span class="severity">${severity}</span> <span>${confidence}</span> <span>${area}</span></p>
  ${body}
  ${renderSightings(sightings)}
</article>`;
