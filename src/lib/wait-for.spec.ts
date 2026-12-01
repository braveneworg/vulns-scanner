/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { waitFor } from './wait-for';

describe('waitFor', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('resolves once the time has passed, and not before', async () => {
    const settled = vi.fn();

    void waitFor(1000).then(settled);
    await vi.advanceTimersByTimeAsync(999);
    const settledEarly = settled.mock.calls.length;

    await vi.advanceTimersByTimeAsync(1);

    expect([settledEarly, settled.mock.calls.length]).toEqual([0, 1]);
  });
});
