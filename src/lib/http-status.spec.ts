/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { isClientErrorStatus, isRedirectStatus, isSuccessStatus } from './http-status';

describe('http-status', () => {
  it.each([
    [199, false],
    [200, true],
    [299, true],
    [300, false],
  ])('isSuccessStatus(%i) is %s', (status, expected) => {
    expect(isSuccessStatus(status)).toBe(expected);
  });

  it.each([
    [299, false],
    [300, true],
    [399, true],
    [400, false],
  ])('isRedirectStatus(%i) is %s', (status, expected) => {
    expect(isRedirectStatus(status)).toBe(expected);
  });

  it.each([
    [399, false],
    [400, true],
    [499, true],
    [500, false],
  ])('isClientErrorStatus(%i) is %s', (status, expected) => {
    expect(isClientErrorStatus(status)).toBe(expected);
  });
});
