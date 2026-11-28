import type { ComponentFinding } from '@/lib/scanner/types/Finding';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';
import type { ServerSoftwareRecord } from '@/lib/scanner/types/ServerSoftwareRecord';

import { describeNvdAnswer } from './render-nvd';
import { escapeHtml, renderAdvisoryList, renderFindingArticle } from './report-parts';

/**
 * Server software a Target announced is reported at lower Confidence than a
 * library the scan read from served code, and the Report must not present the
 * two as if they were equally trustworthy (ADR 0004).
 */

const WHY_UNCONFIRMED =
  'This rests on a version the Target reported about itself in a response header. The scan did not see the software: the version may be patched, incomplete or false, and many Advisories apply only when a particular module is enabled.';

const distributionCaveat = (distribution: string | null | undefined): string =>
  distribution == null
    ? ''
    : `<p>The banner names ${escapeHtml(distribution)}. Distributions fix vulnerabilities in the software they ship without changing this version number, so some or all of these may already be fixed.</p>`;

/** An Unconfirmed Finding for server software, with the reasons it is Unconfirmed in plain words. */
export const renderServerSoftware = (
  { component, version, severity, confidence, advisories, sightings }: ComponentFinding,
  { serverSoftware }: ScanResult
): string => {
  const record = serverSoftware.find((software) => software.product === component && software.version === version);
  const count = `${advisories.length} published ${advisories.length === 1 ? 'Advisory names' : 'Advisories name'}`;

  return renderFindingArticle({
    heading: `${escapeHtml(component)} ${escapeHtml(version)}`,
    severity,
    confidence,
    area: 'Component',
    sightings,
    body: `<p>${count} this version of ${escapeHtml(component)}.</p>
  <p>${WHY_UNCONFIRMED}</p>
  ${distributionCaveat(record?.distribution)}
  ${renderAdvisoryList(advisories)}
  <p><strong>What to do:</strong> Check the installed ${escapeHtml(component)} against these Advisories, and update it if it is unpatched.</p>`,
  });
};

const describeLookup = ({ lookup, lookedUpAt }: ServerSoftwareRecord): string => {
  const sentences = new Map<ServerSoftwareRecord['lookup'], string>([
    ['unavailable', 'the NVD could not be reached, so this version was not checked.'],
    ['not-known', 'not checked, because the scanner has no NVD name for this product.'],
  ]);

  return sentences.get(lookup) ?? describeNvdAnswer(lookup === 'advisories', lookedUpAt ?? '');
};

/**
 * What the scan found out about the server software a Target announced, or
 * nothing when it announced none. The NVD's notice follows the Coverage
 * Statement's last lookup, not this list (`render-nvd.ts`).
 */
export const renderServerCoverage = ({ serverSoftware }: ScanResult): string => {
  if (serverSoftware.length === 0) {
    return '';
  }

  return `<h3>Server software</h3>
  <ul>
    ${serverSoftware
      .map(
        (record) => `<li>${escapeHtml(record.product)} ${escapeHtml(record.version)}: ${describeLookup(record)}</li>`
      )
      .join('\n    ')}
  </ul>`;
};
