/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

const DATE_LENGTH = '2026-11-14'.length;
const TIME_START = '2026-11-14T'.length;
const TIME_END = '2026-11-14T10:00'.length;

/** `2026-11-14T10:00:00.000Z` → `2026-11-14`. A bare date is returned as it is. */
export const formatScanDate = (isoTime: string): string => isoTime.slice(0, DATE_LENGTH);

/** `2026-11-14T10:00:00.000Z` → `2026-11-14 10:00 UTC`. Fixed to UTC so a Report reads the same anywhere. */
export const formatScanTime = (isoTime: string): string =>
  `${formatScanDate(isoTime)} ${isoTime.slice(TIME_START, TIME_END)} UTC`;
