/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { compareVersions, isVersionInRange } from './version-compare';

const order = (first: string, second: string): number => Math.sign(compareVersions(first, second));

describe('compareVersions', () => {
  it.each([
    ['1.2.3', '1.2.3', 0],
    ['1.2.3', '1.2.4', -1],
    ['1.10.0', '1.9.0', 1],
    ['2.0', '1.99.99', 1],
    ['1.2', '1.2.0', 0],
    ['1.2.1', '1.2', 1],
    ['3.0.0-rc1', '3.0.0', -1],
    ['3.0.0-beta.2', '3.0.0-rc.1', -1],
    ['3.0.0-rc1', '3.0.0-rc2', -1],
    ['3.0.0-rc10', '3.0.0-rc9', 1],
    ['1.0.0b1', '1.0.0', -1],
    ['1.0.0', '1.0.0-alpha', 1],
    ['1.12.4-aem', '1.12.4', -1],
    ['v1.2.3', '1.2.3', 0],
  ])('orders %s against %s as %i', (first, second, expected) => {
    expect(order(first, second)).toBe(expected);
  });

  it('is antisymmetric', () => {
    expect(order('3.0.0', '3.0.0-rc1')).toBe(1);
  });
});

describe('isVersionInRange', () => {
  it('includes a version below the upper bound', () => {
    expect(isVersionInRange('1.6.2', { below: '1.6.3' })).toBe(true);
  });

  it('excludes the upper bound itself, which is the fixed version', () => {
    expect(isVersionInRange('1.6.3', { below: '1.6.3' })).toBe(false);
  });

  it('includes the lower bound itself', () => {
    expect(isVersionInRange('1.2.0', { atOrAbove: '1.2.0', below: '1.9.0' })).toBe(true);
  });

  it('excludes a version under the lower bound', () => {
    expect(isVersionInRange('1.1.9', { atOrAbove: '1.2.0', below: '1.9.0' })).toBe(false);
  });

  it('treats a pre-release of the fixed version as still affected', () => {
    expect(isVersionInRange('3.0.0-rc1', { below: '3.0.0' })).toBe(true);
  });
});
