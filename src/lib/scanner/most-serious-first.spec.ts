import type { Severity } from '@/lib/scanner/types/Severity';

import { compareSeverity, mostSeriousFirst } from './most-serious-first';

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
