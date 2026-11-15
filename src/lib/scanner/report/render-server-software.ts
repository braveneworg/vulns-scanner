import type { ComponentFinding } from '@/lib/scanner/types/Finding';
import type { ScanResult, ServerSoftwareRecord } from '@/lib/scanner/types/ScanResult';

import { escapeHtml, renderAdvisory, renderSightings } from './report-parts';

/**
 * Server software a Target announced is reported at lower Confidence than a
 * library the scan read from served code, and the Report must not present the
 * two as if they were equally trustworthy (ADR 0004).
 */

/** A banner such as `Apache/2.4.41` can match a hundred Advisories; the first ones matter most. */
const MAX_ADVISORIES_SHOWN = 20;

const WHY_UNCONFIRMED =
  'This rests on a version the Target reported about itself in a response header. The scan did not see the software: the version may be patched, incomplete or false, and many Advisories apply only when a particular module is enabled.';

const NVD_NOTICE = 'This product uses data from the NVD API but is not endorsed or certified by the NVD.';

const NVD_LIMIT = 'An Advisory the NVD has not yet analysed cannot be found this way.';

const distributionCaveat = (distribution: string | null | undefined): string =>
  distribution == null
    ? ''
    : `<p>The banner names ${escapeHtml(distribution)}. Distributions fix vulnerabilities in their packages without changing this version number, so some or all of these may already be fixed.</p>`;

const describeHiddenAdvisories = (total: number): string =>
  total > MAX_ADVISORIES_SHOWN
    ? `<p>The ${MAX_ADVISORIES_SHOWN} listed first are shown; ${total - MAX_ADVISORIES_SHOWN} more are not listed here.</p>`
    : '';

/** An Unconfirmed Finding for server software, with the reasons it is Unconfirmed in plain words. */
export const renderServerSoftware = (
  { component, version, severity, confidence, advisories, sightings }: ComponentFinding,
  { serverSoftware }: ScanResult
): string => {
  const record = serverSoftware.find((software) => software.product === component && software.version === version);
  const count = `${advisories.length} published ${advisories.length === 1 ? 'Advisory names' : 'Advisories name'}`;

  return `
<article class="finding severity-${severity.toLowerCase()}">
  <h3>${escapeHtml(component)} ${escapeHtml(version)}</h3>
  <p class="labels"><span class="severity">${severity}</span> <span>${confidence}</span> <span>Component</span></p>
  <p>${count} this version of ${escapeHtml(component)}.</p>
  <p>${WHY_UNCONFIRMED}</p>
  ${distributionCaveat(record?.distribution)}
  <ul class="advisories">${advisories.slice(0, MAX_ADVISORIES_SHOWN).map(renderAdvisory).join('')}
  </ul>
  ${describeHiddenAdvisories(advisories.length)}
  <p><strong>What to do:</strong> Check the installed ${escapeHtml(component)} package against these Advisories, and update it if it is unpatched.</p>
  ${renderSightings(sightings)}
</article>`;
};

const describeLookup = ({ lookup, lookedUpAt }: ServerSoftwareRecord): string => {
  const date = escapeHtml((lookedUpAt ?? '').slice(0, 10));
  const sentences = new Map<ServerSoftwareRecord['lookup'], string>([
    ['advisories', `Advisories found in the NVD on ${date}.`],
    ['none', `the NVD listed no Advisories for this version on ${date}.`],
    ['unavailable', 'the NVD could not be reached, so this version was not checked.'],
    ['not-known', 'not checked, because the scanner has no NVD name for this product.'],
  ]);

  return sentences.get(lookup) ?? '';
};

/** What the scan found out about the server software a Target announced, or nothing when it announced none. */
export const renderServerCoverage = ({ serverSoftware }: ScanResult): string => {
  if (serverSoftware.length === 0) {
    return '';
  }

  const askedNvd = serverSoftware.some(({ lookup }) => lookup !== 'not-known');

  return `<h3>Server software</h3>
  <ul>
    ${serverSoftware
      .map(
        (record) => `<li>${escapeHtml(record.product)} ${escapeHtml(record.version)}: ${describeLookup(record)}</li>`
      )
      .join('\n    ')}
  </ul>
  ${askedNvd ? `<p>${NVD_LIMIT}</p>\n  <p>${NVD_NOTICE}</p>` : ''}`;
};
