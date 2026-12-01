/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import type { VersionRange } from '@/lib/scanner/components/version-compare';
import { compareVersions } from '@/lib/scanner/components/version-compare';
import { compareSeverity } from '@/lib/scanner/most-serious-first';
import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import { CONFIDENCES } from '@/lib/scanner/types/Confidence';
import type { DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { ComponentFinding, Finding, WeaknessFinding } from '@/lib/scanner/types/Finding';
import { type Outcome, STOPPED_EARLY } from '@/lib/scanner/types/Outcome';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';
import { SEVERITIES } from '@/lib/scanner/types/Severity';

import { formatScanDate, formatScanTime } from './format-scan-time';
import {
  askedNvdAboutComponents,
  describeComponentLookup,
  nvdAnsweredForComponents,
  renderNvdNotice,
} from './render-nvd';
import { renderSelfReported } from './render-self-reported';
import { escapeHtml, renderAdvisoryList, renderFindingArticle } from './report-parts';
import { REPORT_STYLES } from './report-styles';

const REPORT_POLICY = "default-src 'none'; style-src 'unsafe-inline'";

const OUTCOME_MEANINGS = new Map<Outcome, string>([
  ['Complete', 'The scan examined every page it set out to examine.'],
  [
    'Cut Short',
    'The scan stopped at its Page Budget with links still unvisited. Pages it did not reach are not covered.',
  ],
  [
    'Blocked',
    'The Target challenged, refused or rate-limited the scan, so the scan stopped. It did not retry or work around the block.',
  ],
  ['Unreachable', 'The Entered Address never answered, so nothing was examined.'],
]);

const PASSIVE_SCAN_LIMITS =
  'This was a Passive Scan: it requested only what an ordinary visitor’s browser would request. It cannot see software the Target runs but never reveals, anything behind a login, or weaknesses that only show when a Target is attacked. A Report with no Findings does not mean the Target is safe.';

const CODE_READING_LIMITS =
  'Checks that read served code match the text of script files and of each page’s own HTML against known patterns. They do not run the code or follow a value through it, so a secret of a kind they do not know, or unsafe code written another way, is not recognised, and a match is not proof that the code is ever reached.';

const sortFindings = (findings: Finding[]): Finding[] =>
  findings.toSorted(
    (first, second) =>
      compareSeverity(first, second) || CONFIDENCES.indexOf(first.confidence) - CONFIDENCES.indexOf(second.confidence)
  );

const renderHeading = ({ enteredAddress, target, startedAt }: ScanResult): string => `
<header>
  <h1>Passive Scan Report</h1>
  <dl class="facts">
    <dt>Entered Address</dt><dd>${escapeHtml(enteredAddress)}</dd>
    <dt>Target</dt><dd>${target === null ? 'None: the Entered Address never answered' : escapeHtml(target)}</dd>
    <dt>Scanned</dt><dd>${escapeHtml(formatScanTime(startedAt))}</dd>
  </dl>
</header>`;

const renderOutcome = ({ outcome, outcomeDetail }: ScanResult): string => `
<section class="outcome outcome-${outcome === 'Complete' ? 'complete' : 'incomplete'}">
  <h2>Outcome: ${outcome}</h2>
  ${outcomeDetail === null ? '' : `<p><strong>${escapeHtml(outcomeDetail)}</strong></p>`}
  <p>${OUTCOME_MEANINGS.get(outcome)}</p>
</section>`;

const renderCounts = (findings: Finding[]): string => `
<ul class="counts">
  ${SEVERITIES.map((severity) => {
    const count = findings.filter((finding) => finding.severity === severity).length;

    return `<li class="severity-${severity.toLowerCase()}"><strong>${count}</strong> ${severity}</li>`;
  }).join('\n  ')}
</ul>`;

const renderWeakness = ({
  title,
  severity,
  confidence,
  area,
  explanation,
  remediation,
  sightings,
}: WeaknessFinding): string =>
  renderFindingArticle({
    heading: escapeHtml(title),
    severity,
    confidence,
    area,
    sightings,
    body: `<p>${escapeHtml(explanation)}</p>
  <p><strong>What to do:</strong> ${escapeHtml(remediation)}</p>`,
  });

/** The lowest version that is past every one of these affected ranges. */
const fixedVersion = (first: VersionRange, rest: VersionRange[]): string =>
  rest.reduce((highest, { below }) => (compareVersions(below, highest) > 0 ? below : highest), first.below);

/**
 * Names the version to update to only when every Advisory says which version
 * fixed it. An NVD entry does not, and the version past the others' ranges
 * could still be one it covers.
 */
const whatToDo = (component: string, advisories: Advisory[]): string => {
  const ranges = advisories.flatMap(({ range }) => (range === null ? [] : [range]));
  const [first, ...rest] = ranges;

  return first === undefined || ranges.length < advisories.length
    ? `Update ${component} to a version that no listed Advisory covers. Where an Advisory does not say which version fixed it, read it before choosing one.`
    : `Update ${component} to ${escapeHtml(fixedVersion(first, rest))} or later.`;
};

const renderComponent = ({
  component,
  version,
  severity,
  confidence,
  advisories,
  sightings,
}: ComponentFinding): string =>
  renderFindingArticle({
    heading: `${escapeHtml(component)} ${escapeHtml(version)}`,
    severity,
    confidence,
    area: 'Component',
    sightings,
    body: `<p>${advisories.length} published ${advisories.length === 1 ? 'Advisory covers' : 'Advisories cover'} this version of ${escapeHtml(component)}.</p>
  ${renderAdvisoryList(advisories)}
  <p><strong>What to do:</strong> ${whatToDo(escapeHtml(component), advisories)}</p>`,
  });

const renderFinding = (finding: Finding): string => {
  if (finding.kind === 'weakness') {
    return renderWeakness(finding);
  }

  // A component the Target reported about itself is worded differently from one identified from served code.
  return finding.identifiedFrom === 'self-report' ? renderSelfReported(finding) : renderComponent(finding);
};

const NOT_A_CLEAN_BILL =
  'That does not mean the Target is safe: see the Coverage Statement for what this scan could not see.';

const renderNoFindings = ({ outcome, robotsFile }: ScanResult): string => {
  if (outcome !== 'Complete') {
    return '<p>Nothing was reported for the pages examined, but the scan did not examine the whole Target.</p>';
  }

  // Complete, but of one page: an unreadable robots.txt means no link was followed.
  return robotsFile === 'unavailable'
    ? `<p>No Findings on the entry page, the only page examined: the Target’s robots.txt could not be read, so no links were followed. ${NOT_A_CLEAN_BILL}</p>`
    : `<p>No Findings. ${NOT_A_CLEAN_BILL}</p>`;
};

const renderFindings = (result: ScanResult): string => {
  const { outcome, findings } = result;

  if (findings.length === 0) {
    // A scan that was stopped early has no result to state, not an empty one.
    return STOPPED_EARLY.includes(outcome) ? '' : `<section><h2>Findings</h2>${renderNoFindings(result)}</section>`;
  }

  const partialNote = STOPPED_EARLY.includes(outcome)
    ? '<p class="partial"><strong>Partial:</strong> these Findings cover only the pages examined before the scan was blocked.</p>'
    : '';

  return `
<section>
  <h2>Findings</h2>
  ${partialNote}
  ${renderCounts(findings)}
  ${sortFindings(findings).map(renderFinding).join('\n')}
</section>`;
};

const describeAvoidedPages = (pagesAskedToAvoid: number): string => {
  if (pagesAskedToAvoid === 0) {
    return 'The Target’s robots.txt put none of the linked pages off limits.';
  }

  const pages = pagesAskedToAvoid === 1 ? '1 linked page. It was' : `${pagesAskedToAvoid} linked pages. They were`;

  return `The Target’s robots.txt asked crawlers to stay out of ${pages} not requested.`;
};

/** What the scan did about the Target's robots.txt, or nothing for a scan that stopped at the entry page. */
const describeRobots = ({ robotsFile, pagesAskedToAvoid }: ScanResult): string => {
  const sentences = new Map<ScanResult['robotsFile'], string>([
    ['found', describeAvoidedPages(pagesAskedToAvoid)],
    ['missing', 'The Target has no robots.txt, so no page was off limits.'],
    [
      'unavailable',
      'The Target’s robots.txt could not be read, so the scan followed no links and examined only the entry page.',
    ],
  ]);
  const sentence = sentences.get(robotsFile);

  return sentence === undefined ? '' : `<p>${sentence}</p>`;
};

const DETECTION_LIMIT =
  'In the code the Target served, components are identified from the address a script is loaded from, from what the running page reports about itself, and from recognisable text inside script files. A component bundled in a form none of these recognise is not identified.';

const describeUnexaminedScripts = (count: number): string => {
  if (count === 0) {
    return '';
  }

  const files = count === 1 ? '1 script file was' : `${count} script files were`;

  return `<p>${files} too large or too slow to look inside, so a component bundled there, a secret or unsafe code in ${count === 1 ? 'it' : 'them'} would be missed.</p>`;
};

/** A re-check matches every Detected Component again, however it was identified, and asks the NVD about each. */
const describeRecheck = (recheckedAt: string, result: ScanResult): string =>
  `<p>Findings for Detected Components were re-checked on ${escapeHtml(formatScanDate(recheckedAt))} without visiting the Target again.${
    askedNvdAboutComponents(result)
      ? ' Each component was looked up in the NVD again. The date given for it above is that of the answer used, which is an earlier one when the NVD could not be asked.'
      : ''
  }</p>`;

const describeComponent = ({ name, version, identifiedFrom, nvd }: DetectedComponent): string =>
  `${escapeHtml(name)} ${escapeHtml(version)}${nvd === undefined ? '' : `: ${describeComponentLookup(nvd, identifiedFrom)}`}`;

const listComponents = (label: string, components: DetectedComponent[]): string =>
  `<p>${label}</p>
  <ul>
    ${components.map((component) => `<li>${describeComponent(component)}</li>`).join('\n    ')}
  </ul>`;

const describeSources = (result: ScanResult, advisorySource: string, advisoriesAsOf: string): string =>
  `Advisories came from the ${escapeHtml(advisorySource)}, current as of ${escapeHtml(formatScanDate(advisoriesAsOf))}${
    nvdAnsweredForComponents(result) ? ', and from the NVD on the date given for each component' : ''
  }.`;

const NO_ADVISORY_DATA = '<p>No Advisory data was used, so components were not matched against Advisories.</p>';
/** Said instead when the Target reported components, which need no Advisory data and may well have been matched. */
const NONE_FROM_SERVED_CODE =
  '<p>No Advisory data was used, so no component could be identified from the code the Target served.</p>';

/**
 * The components the Target reported about itself, as a group of their own
 * marked Unconfirmed, or nothing when it reported none. They are kept apart
 * from those identified from served code so that a reader never takes a claim
 * for an observation.
 */
const renderReported = ({ detectedComponents }: ScanResult): string => {
  const reported = detectedComponents.filter(({ identifiedFrom }) => identifiedFrom === 'self-report');

  return reported.length === 0 ? '' : listComponents('Reported by the Target about itself (Unconfirmed):', reported);
};

/**
 * The components identified from the code the Target served, with what that
 * way of identifying them can miss. The limit is stated here, before anything
 * the Target reported, because it is a limit of this way only.
 */
const renderFromServedCode = ({ detectedComponents, unexaminedScriptCount }: ScanResult): string => {
  const served = detectedComponents.filter(({ identifiedFrom }) => identifiedFrom === 'served-code');
  const components =
    served.length === 0
      ? `<p>${detectedComponents.length === 0 ? 'No third-party components were identified.' : 'No components were identified from the code the Target served.'}</p>`
      : listComponents('Identified from the code the Target served:', served);

  return `${components}
  <p>${DETECTION_LIMIT}</p>
  ${describeUnexaminedScripts(unexaminedScriptCount)}`;
};

/** Every Detected Component, in its two groups, with where their Advisories came from. */
const renderComponentCoverage = (result: ScanResult): string => {
  const { advisorySource, advisoriesAsOf, advisoriesRecheckedAt } = result;
  const reported = renderReported(result);

  if (advisorySource !== null && advisoriesAsOf !== null) {
    return `<h3>Detected Components</h3>
  ${renderFromServedCode(result)}
  ${reported}
  <p>${describeSources(result, advisorySource, advisoriesAsOf)}</p>
  ${advisoriesRecheckedAt === null ? '' : describeRecheck(advisoriesRecheckedAt, result)}`;
  }

  // Without Advisory data nothing in served code can be recognised, but what a Target reports about itself still is.
  return reported === ''
    ? NO_ADVISORY_DATA
    : `<h3>Detected Components</h3>
  ${NONE_FROM_SERVED_CODE}
  ${reported}`;
};

/** What the scan set out to examine and did not: pages past the Page Budget, and pages that did not load. */
const describeUnexaminedPages = ({ outcome, pagesNotLoaded }: ScanResult): string => {
  const cutShort =
    outcome === 'Cut Short'
      ? '<p>The scan stopped at its Page Budget with links still unvisited, so the pages it did not reach are not covered.</p>'
      : '';
  const pages =
    pagesNotLoaded === 1
      ? '1 linked page did not load and was'
      : `${pagesNotLoaded} linked pages did not load and were`;
  const notLoaded = pagesNotLoaded === 0 ? '' : `<p>${pages} not examined.</p>`;

  return `${cutShort}${notLoaded}`;
};

const renderCoverage = (result: ScanResult): string => {
  const { scannedPages, checksPerformed, pageBudget } = result;
  const pageCount = `${scannedPages.length} Scanned ${scannedPages.length === 1 ? 'Page' : 'Pages'}`;

  return `
<section class="coverage">
  <h2>Coverage Statement</h2>
  <p>${pageCount} examined, of a Page Budget of ${pageBudget}.</p>
  ${describeUnexaminedPages(result)}
  ${describeRobots(result)}
  <ul>
    ${scannedPages.map(({ address }) => `<li class="address">${escapeHtml(address)}</li>`).join('\n    ')}
  </ul>
  ${renderComponentCoverage(result)}
  ${renderNvdNotice(result)}
  <h3>Checks performed</h3>
  <ul>
    ${checksPerformed.map((title) => `<li>${escapeHtml(title)}</li>`).join('\n    ')}
  </ul>
  <p>${CODE_READING_LIMITS}</p>
  <p>${PASSIVE_SCAN_LIMITS}</p>
</section>`;
};

/**
 * Builds the Report: one self-contained HTML document that loads nothing from
 * the network and stands alone, independent of the scanner that made it.
 */
export const renderReport = (result: ScanResult): string => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${REPORT_POLICY}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Report: ${escapeHtml(result.target ?? result.enteredAddress)}</title>
<style>${REPORT_STYLES}</style>
</head>
<body>
<main>
${renderHeading(result)}
${renderOutcome(result)}
${renderFindings(result)}
${renderCoverage(result)}
</main>
</body>
</html>
`;
