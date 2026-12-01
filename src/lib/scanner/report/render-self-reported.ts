/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { ComponentFinding } from '@/lib/scanner/types/Finding';

import { escapeHtml, renderAdvisoryList, renderFindingArticle } from './report-parts';

/**
 * A component the Target reported about itself is reported at lower
 * Confidence than one the scan identified from served code, and the Report
 * must not present the two as if they were equally trustworthy. So its
 * Finding says, in plain words, why it is Unconfirmed.
 */

const WHY_UNCONFIRMED =
  'This rests on a version the Target reported about itself in a response header. The scan did not see the software: the version may be patched, incomplete or false, and many Advisories apply only when a particular module is enabled.';

const distributionCaveat = (distribution: string | undefined): string =>
  distribution === undefined
    ? ''
    : `<p>The banner names ${escapeHtml(distribution)}. Distributions fix vulnerabilities in the software they ship without changing this version number, so some or all of these may already be fixed.</p>`;

/** An Unconfirmed Finding for a component the Target reported about itself, with the reasons it is Unconfirmed. */
export const renderSelfReported = ({
  component,
  version,
  distribution,
  severity,
  confidence,
  advisories,
  sightings,
}: ComponentFinding): string => {
  const count = `${advisories.length} published ${advisories.length === 1 ? 'Advisory names' : 'Advisories name'}`;

  return renderFindingArticle({
    heading: `${escapeHtml(component)} ${escapeHtml(version)}`,
    severity,
    confidence,
    area: 'Component',
    sightings,
    body: `<p>${count} this version of ${escapeHtml(component)}.</p>
  <p>${WHY_UNCONFIRMED}</p>
  ${distributionCaveat(distribution)}
  ${renderAdvisoryList(advisories)}
  <p><strong>What to do:</strong> Check the installed ${escapeHtml(component)} against these Advisories, and update it if it is unpatched.</p>`,
  });
};
