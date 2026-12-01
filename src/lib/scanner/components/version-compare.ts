/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/** The affected range of one Advisory: from `atOrAbove` (or the beginning) up to, not including, `below`. */
export interface VersionRange {
  atOrAbove?: string;
  below: string;
}

type VersionPart = number | string;

/** `3.0.0-rc10` → `[3, 0, 0, 'rc', 10]`. Separators and a leading `v` carry no meaning. */
const toParts = (version: string): VersionPart[] =>
  (
    version
      .toLowerCase()
      .replace(/^v/, '')
      .match(/\d+|[a-z]+/g) ?? []
  ).map((part) => (/^\d/.test(part) ? Number(part) : part));

/**
 * Compares one position. A missing part is a release with nothing after it: it
 * equals a trailing zero, comes before any other number, and comes after a
 * word, because a word marks a pre-release (`3.0.0-rc1` is before `3.0.0`).
 */
const comparePart = (first: VersionPart | undefined, second: VersionPart | undefined): number => {
  const firstRank = typeof first === 'string' ? -1 : (first ?? 0);
  const secondRank = typeof second === 'string' ? -1 : (second ?? 0);

  if (typeof first === 'string' && typeof second === 'string') {
    return first.localeCompare(second);
  }

  return firstRank - secondRank;
};

/** Negative when `first` is the older version, positive when it is the newer, zero when they are the same. */
export const compareVersions = (first: string, second: string): number => {
  const firstParts = toParts(first);
  const secondParts = toParts(second);
  const length = Math.max(firstParts.length, secondParts.length);

  for (let index = 0; index < length; index += 1) {
    const difference = comparePart(firstParts.at(index), secondParts.at(index));

    if (difference !== 0) {
      return difference;
    }
  }

  return 0;
};

export const isVersionInRange = (version: string, { atOrAbove, below }: VersionRange): boolean =>
  compareVersions(version, below) < 0 && (atOrAbove === undefined || compareVersions(version, atOrAbove) >= 0);
