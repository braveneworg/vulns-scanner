import { compareVersions } from '@/lib/scanner/components/version-compare';
import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import { CONFIDENCES } from '@/lib/scanner/types/Confidence';
import type { ComponentFinding, Finding, Sighting, WeaknessFinding } from '@/lib/scanner/types/Finding';
import type { Outcome } from '@/lib/scanner/types/Outcome';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';
import { SEVERITIES } from '@/lib/scanner/types/Severity';

import { formatScanTime } from './format-scan-time';
import { REPORT_STYLES } from './report-styles';

/**
 * Everything in a ScanResult that came from the Target — addresses, header
 * values, evidence — is untrusted. Every value passes through `escapeHtml`
 * before it reaches the document, nothing is ever written into an attribute
 * or turned into a link, and the document's own Content-Security-Policy
 * forbids scripts and network loads as a second line of defence.
 */
const escapeHtml = (text: string): string =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');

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

const STOPPED_EARLY: readonly Outcome[] = ['Blocked', 'Unreachable'];

const PASSIVE_SCAN_LIMITS =
  'This was a Passive Scan: it requested only what an ordinary visitor’s browser would request. It cannot see software the Target runs but never reveals, anything behind a login, or weaknesses that only show when a site is attacked. A Report with no Findings does not mean the Target is safe.';

const sortFindings = (findings: Finding[]): Finding[] =>
  findings.toSorted(
    (first, second) =>
      SEVERITIES.indexOf(first.severity) - SEVERITIES.indexOf(second.severity) ||
      CONFIDENCES.indexOf(first.confidence) - CONFIDENCES.indexOf(second.confidence)
  );

const renderHeading = ({ enteredAddress, target, startedAt }: ScanResult): string => `
<header>
  <h1>Site vulnerability Report</h1>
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

const renderSighting = ({ pageAddress, evidence }: Sighting): string => `
    <li>
      <span class="address">${escapeHtml(pageAddress)}</span>
      ${evidence.map((line) => `<code>${escapeHtml(line)}</code>`).join('\n      ')}
    </li>`;

const renderSightings = (sightings: Sighting[]): string => `
  <h4>Seen on</h4>
  <ul class="sightings">${sightings.map(renderSighting).join('')}
  </ul>`;

const renderWeakness = ({
  title,
  severity,
  confidence,
  area,
  explanation,
  remediation,
  sightings,
}: WeaknessFinding): string => `
<article class="finding severity-${severity.toLowerCase()}">
  <h3>${escapeHtml(title)}</h3>
  <p class="labels"><span class="severity">${severity}</span> <span>${confidence}</span> <span>${area}</span></p>
  <p>${escapeHtml(explanation)}</p>
  <p><strong>What to do:</strong> ${escapeHtml(remediation)}</p>
  ${renderSightings(sightings)}
</article>`;

const renderAdvisory = ({ severity, summary, identifiers, references, range }: Advisory): string => `
    <li class="severity-${severity.toLowerCase()}">
      <span class="severity">${severity}</span> ${escapeHtml(summary)}
      <span class="advisory-facts">${escapeHtml(identifiers.join(', '))} Fixed in ${escapeHtml(range.below)}</span>
      ${references.map((reference) => `<span class="address">${escapeHtml(reference)}</span>`).join('\n      ')}
    </li>`;

/** The lowest version that is past every listed Advisory's affected range. */
const fixedVersion = (advisories: Advisory[]): string =>
  advisories
    .map(({ range }) => range.below)
    .reduce((highest, below) => (compareVersions(below, highest) > 0 ? below : highest));

const renderComponent = ({
  component,
  version,
  severity,
  confidence,
  advisories,
  sightings,
}: ComponentFinding): string => `
<article class="finding severity-${severity.toLowerCase()}">
  <h3>${escapeHtml(component)} ${escapeHtml(version)}</h3>
  <p class="labels"><span class="severity">${severity}</span> <span>${confidence}</span> <span>Component</span></p>
  <p>${advisories.length} published ${advisories.length === 1 ? 'Advisory covers' : 'Advisories cover'} this version of ${escapeHtml(component)}.</p>
  <ul class="advisories">${advisories.map(renderAdvisory).join('')}
  </ul>
  <p><strong>What to do:</strong> Update ${escapeHtml(component)} to ${escapeHtml(fixedVersion(advisories))} or later.</p>
  ${renderSightings(sightings)}
</article>`;

const renderFinding = (finding: Finding): string =>
  finding.kind === 'weakness' ? renderWeakness(finding) : renderComponent(finding);

const renderNoFindings = (outcome: Outcome): string =>
  outcome === 'Complete'
    ? '<p>No Findings. That does not mean the Target is safe: see the Coverage Statement for what this scan could not see.</p>'
    : '<p>Nothing was reported for the pages examined, but the scan did not examine the whole Target.</p>';

const renderFindings = ({ outcome, findings }: ScanResult): string => {
  if (findings.length === 0) {
    // A scan that was stopped early has no result to state, not an empty one.
    return STOPPED_EARLY.includes(outcome) ? '' : `<section><h2>Findings</h2>${renderNoFindings(outcome)}</section>`;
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
  'Components are identified from the address a script is loaded from, from what the running page reports about itself, and from recognisable text inside script files. A library bundled in a form none of these recognise is not identified.';

const describeUnexaminedScripts = (count: number): string => {
  if (count === 0) {
    return '';
  }

  const files = count === 1 ? '1 script file was' : `${count} script files were`;

  return `<p>${files} too large or too slow to look inside, so a library bundled there would be missed.</p>`;
};

const renderComponentCoverage = ({
  advisorySource,
  advisoriesAsOf,
  advisoriesRecheckedAt,
  detectedComponents,
  unexaminedScriptCount,
}: ScanResult): string => {
  if (advisorySource === null || advisoriesAsOf === null) {
    return '<p>No Advisory data was used, so components were not checked for known vulnerabilities.</p>';
  }

  const components =
    detectedComponents.length === 0
      ? '<p>No third-party components were identified.</p>'
      : `<ul>
    ${detectedComponents.map(({ name, version }) => `<li>${escapeHtml(name)} ${escapeHtml(version)}</li>`).join('\n    ')}
  </ul>`;

  const recheckNote =
    advisoriesRecheckedAt === null
      ? ''
      : `<p>Component Findings were re-checked on ${escapeHtml(advisoriesRecheckedAt.slice(0, 10))} without visiting the Target again.</p>`;

  return `<h3>Detected Components</h3>
  ${components}
  <p>${DETECTION_LIMIT}</p>
  ${describeUnexaminedScripts(unexaminedScriptCount)}
  <p>Advisories came from the ${escapeHtml(advisorySource)}, current as of ${escapeHtml(advisoriesAsOf.slice(0, 10))}.</p>
  ${recheckNote}`;
};

const renderCoverage = (result: ScanResult): string => {
  const { scannedPages, checksPerformed, pageBudget } = result;
  const pageCount = `${scannedPages.length} Scanned ${scannedPages.length === 1 ? 'Page' : 'Pages'}`;

  return `
<section class="coverage">
  <h2>Coverage Statement</h2>
  <p>${pageCount} examined, of a Page Budget of ${pageBudget}.</p>
  ${describeRobots(result)}
  <ul>
    ${scannedPages.map(({ address }) => `<li class="address">${escapeHtml(address)}</li>`).join('\n    ')}
  </ul>
  ${renderComponentCoverage(result)}
  <h3>Checks performed</h3>
  <ul>
    ${checksPerformed.map((title) => `<li>${escapeHtml(title)}</li>`).join('\n    ')}
  </ul>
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
