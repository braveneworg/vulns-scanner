/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import {
  ADDRESS_INTO_PAGE_SAMPLES,
  NOT_ADDRESS_INTO_PAGE,
  NOT_STORED_CREDENTIALS,
  STORED_CREDENTIAL_SAMPLES,
} from '@/lib/scanner/test-utils/pattern-samples';
import type { CodePattern } from '@/lib/scanner/types/CodePattern';

import { ADDRESS_INTO_PAGE, CODE_PATTERNS, STORED_CREDENTIAL } from './code-patterns';

/** Builds a pattern the way the browser does: letter case matters unless the pattern says otherwise. */
const compile = ({ source, ignoreCase = false }: CodePattern): RegExp => new RegExp(source, ignoreCase ? 'i' : '');

/** The kinds of unsafe code a sample is recognised as, each once. */
const kindsIn = (text: string): string[] => [
  ...new Set(CODE_PATTERNS.filter((pattern) => compile(pattern).test(text)).map(({ kind }) => kind)),
];

describe('CODE_PATTERNS', () => {
  describe('text an attacker can choose, written into the page or run as code', () => {
    it.each(ADDRESS_INTO_PAGE_SAMPLES)('recognises %s', (_description, code) => {
      expect(kindsIn(code)).toEqual([ADDRESS_INTO_PAGE]);
    });

    it.each(NOT_ADDRESS_INTO_PAGE)('does not mistake %s for one', (_description, code) => {
      expect(kindsIn(code)).toEqual([]);
    });
  });

  describe('a sign-in token or password kept in web storage', () => {
    it.each(STORED_CREDENTIAL_SAMPLES)('recognises %s', (_description, code) => {
      expect(kindsIn(code)).toEqual([STORED_CREDENTIAL]);
    });

    it.each(NOT_STORED_CREDENTIALS)('does not mistake %s for one', (_description, code) => {
      expect(kindsIn(code)).toEqual([]);
    });
  });

  it('holds only patterns that compile', () => {
    expect(CODE_PATTERNS.map((pattern) => compile(pattern) instanceof RegExp)).not.toContain(false);
  });

  // An inline (?i:…) group matched in the scan's Chromium and silently did not in Node. The samples above
  // are run in Chromium too, by shipped-patterns.browser.spec.ts; this keeps the known trap out by name.
  it('never relies on an inline case-insensitive group', () => {
    expect(CODE_PATTERNS.filter(({ source }) => source.includes('(?i'))).toEqual([]);
  });
});
