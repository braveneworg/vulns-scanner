/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { compareExploitedThenSeverity } from '@/lib/scanner/most-serious-first';
import type { Advisory } from '@/lib/scanner/types/AdvisorySet';

/** The NVD entry that names the same CVE as a Retire.js Advisory, if there is one. */
const sameInNvd = ({ identifiers }: Advisory, fromNvd: Advisory[]): Advisory | undefined =>
  fromNvd.find((entry) => entry.identifiers.some((identifier) => identifiers.includes(identifier)));

/** The Retire.js Advisory, with what only the NVD says about the same CVE. */
const withNvdFacts = (advisory: Advisory, entry: Advisory): Advisory => {
  const knownExploitedSince = advisory.knownExploitedSince ?? entry.knownExploitedSince;

  return {
    ...advisory,
    references: [...new Set([...advisory.references, ...entry.references])],
    ...(knownExploitedSince === undefined ? {} : { knownExploitedSince }),
  };
};

/**
 * One list of the Advisories the two sources give for a Detected Component.
 * An NVD entry for a CVE the Retire.js data already names is the same
 * Advisory, so it is listed once: the Retire.js one is kept, for the affected
 * range it gives, and takes from the NVD what only the NVD says, which is
 * whether CISA lists it as exploited and where the NVD's page is. Every other
 * NVD entry is listed as the NVD gave it. Advisories known to be exploited
 * come first.
 */
export const mergeAdvisories = (fromRetire: Advisory[], fromNvd: Advisory[]): Advisory[] => {
  const named = new Set<Advisory>();
  const retire = fromRetire.map((advisory) => {
    const entry = sameInNvd(advisory, fromNvd);

    if (entry === undefined) {
      return advisory;
    }

    named.add(entry);

    return withNvdFacts(advisory, entry);
  });

  return [...retire, ...fromNvd.filter((entry) => !named.has(entry))].toSorted(compareExploitedThenSeverity);
};
