import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import type { Sighting } from '@/lib/scanner/types/Finding';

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

export const renderSightings = (sightings: Sighting[]): string => `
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

export const renderAdvisory = (advisory: Advisory): string => `
    <li class="severity-${advisory.severity.toLowerCase()}">
      <span class="severity">${advisory.severity}</span> ${escapeHtml(advisory.summary)}
      <span class="advisory-facts">${escapeHtml(advisoryFacts(advisory))}</span>
      ${advisory.references.map((reference) => `<span class="address">${escapeHtml(reference)}</span>`).join('\n      ')}
    </li>`;
