/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { NOT_SECRETS, SECRET_SAMPLES } from '@/lib/scanner/test-utils/pattern-samples';

import { SECRET_PATTERNS } from './secret-patterns';

/** The kinds of secret each sample is recognised as. */
const kindsIn = (text: string): string[] =>
  SECRET_PATTERNS.filter(({ source }) => new RegExp(source).test(text)).map(({ kind }) => kind);

describe('SECRET_PATTERNS', () => {
  it.each(SECRET_SAMPLES)('recognises a %s', (kind, sample) => {
    expect(kindsIn(`var config = { value: "${sample}" };`)).toEqual([kind]);
  });

  it.each(NOT_SECRETS)('does not mistake %s for a secret', (_description, sample) => {
    expect(kindsIn(sample)).toEqual([]);
  });

  it('gives every kind a distinct name', () => {
    const kinds = SECRET_PATTERNS.map(({ kind }) => kind);

    expect(new Set(kinds).size).toBe(kinds.length);
  });
});
