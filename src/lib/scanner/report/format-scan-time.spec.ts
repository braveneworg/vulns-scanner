/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { formatScanDate, formatScanTime } from './format-scan-time';

describe('format-scan-time', () => {
  it('formats a scan time to the minute, in UTC', () => {
    expect(formatScanTime('2026-11-14T10:00:05.000Z')).toBe('2026-11-14 10:00 UTC');
  });

  it('formats a date from a time', () => {
    expect(formatScanDate('2027-03-02T09:30:00.000Z')).toBe('2027-03-02');
  });

  it('leaves a bare date as it is', () => {
    expect(formatScanDate('2026-11-11')).toBe('2026-11-11');
  });
});
