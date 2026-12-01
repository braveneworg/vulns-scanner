/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Severity } from '@/lib/scanner/types/Severity';

import { compareExploitedThenSeverity, compareSeverity, mostSeriousFirst } from './most-serious-first';

describe('mostSeriousFirst', () => {
  const item = (name: string, severity: Severity) => ({ name, severity });

  it('orders by Severity, most serious first', () => {
    const ordered = mostSeriousFirst([item('a', 'Low'), item('b', 'Critical'), item('c', 'Informational')]);

    expect(ordered.map(({ name }) => name)).toEqual(['b', 'a', 'c']);
  });

  it('keeps the given order within one Severity', () => {
    const ordered = mostSeriousFirst([item('first', 'High'), item('second', 'High'), item('top', 'Critical')]);

    expect(ordered.map(({ name }) => name)).toEqual(['top', 'first', 'second']);
  });

  it('leaves the list it was given untouched', () => {
    const given = [item('a', 'Low'), item('b', 'Critical')];

    mostSeriousFirst(given);

    expect(given.map(({ name }) => name)).toEqual(['a', 'b']);
  });

  it.each([
    ['Critical', 'Low', -1],
    ['Low', 'Critical', 1],
    ['Medium', 'Medium', 0],
  ] as const)('compares %s with %s as %i', (first, second, sign) => {
    expect(Math.sign(compareSeverity({ severity: first }, { severity: second }))).toBe(sign);
  });
});

describe('compareExploitedThenSeverity', () => {
  const exploited = (severity: Severity) => ({ severity, knownExploitedSince: '2025-01-23' });

  it('puts an Advisory known to be exploited ahead of a more serious one that is not', () => {
    expect(Math.sign(compareExploitedThenSeverity(exploited('Low'), { severity: 'Critical' }))).toBe(-1);
  });

  it.each([
    ['neither is known to be exploited', { severity: 'Critical' }, { severity: 'Low' }],
    ['both are known to be exploited', exploited('Critical'), exploited('Low')],
  ] as const)('orders two by Severity when %s', (_case, first, second) => {
    expect([
      Math.sign(compareExploitedThenSeverity(first, second)),
      Math.sign(compareExploitedThenSeverity(second, first)),
    ]).toEqual([-1, 1]);
  });
});
