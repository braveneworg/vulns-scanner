/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { runInNewContext } from 'node:vm';

import { AWS_KEY, FAKE_KEY, JQUERY_BANNER, WRITES_ADDRESS } from '@/lib/scanner/test-utils/inspection-fixture';
import type { CodePattern } from '@/lib/scanner/types/CodePattern';

import { inspectScript, type ScriptFindings } from './script-inspection';

/**
 * `inspectScript` runs inside a page of the browser during a scan. Here it is
 * called as the plain function it is: text and patterns in, findings out.
 * What only Chromium can show (the page it runs in, its own regular
 * expressions) is tested in script-examination.browser.spec.ts.
 */

const NOTHING_TO_FIND = { contentPatterns: [], secretPatterns: [], codePatterns: [] };

const SHARE_LINK = `var a=1;document.write("<a href='"+location.href+"'>Share</a>");`;

describe('inspectScript', () => {
  describe('looking for bundled libraries', () => {
    const inspect = (text: string, contentPatterns: string[] = [JQUERY_BANNER]): ScriptFindings['hits'] =>
      inspectScript({ ...NOTHING_TO_FIND, text, contentPatterns }).hits;

    it('records which pattern matched and the version it captured', () => {
      expect(inspect('var a=1;/*! jQuery v3.6.0 | (c) OpenJS */var b=2;')).toEqual([
        { pattern: JQUERY_BANNER, version: '3.6.0' },
      ]);
    });

    it('records nothing for a pattern the text does not match', () => {
      expect(inspect('var a=1;')).toEqual([]);
    });

    it('skips a pattern that does not compile, and goes on to the next', () => {
      expect(inspect('/*! jQuery v3.6.0 */', ['(unclosed', JQUERY_BANNER])).toEqual([
        { pattern: JQUERY_BANNER, version: '3.6.0' },
      ]);
    });

    it('records nothing for a pattern that matches without capturing a version', () => {
      expect(inspect('/*! jQuery v3.6.0 */', ['jQuery'])).toEqual([]);
    });

    it('truncates an overlong captured version', () => {
      expect(inspect(`/*! jQuery v${'9'.repeat(500)} */`)).toEqual([
        { pattern: JQUERY_BANNER, version: '9'.repeat(64) },
      ]);
    });
  });

  describe('looking for secrets', () => {
    const inspect = (text: string): ScriptFindings =>
      inspectScript({ ...NOTHING_TO_FIND, text, secretPatterns: [{ kind: 'Broken', source: '(unclosed' }, AWS_KEY] });

    it('records a secret by kind and masked beginning only', () => {
      expect(inspect(`var config={key:"${FAKE_KEY}"};`).secrets).toEqual([{ kind: 'AWS access key', masked: 'AKIA…' }]);
    });

    it('never hands back the secret itself', () => {
      expect(JSON.stringify(inspect(`var config={key:"${FAKE_KEY}"};`))).not.toContain(FAKE_KEY);
    });

    it('records a secret once, however often it appears', () => {
      expect(inspect(`a="${FAKE_KEY}";b="${FAKE_KEY}";`).secrets).toHaveLength(1);
    });

    it('records none in text that holds none', () => {
      expect(inspect('var a=1;').secrets).toEqual([]);
    });
  });

  describe('looking for unsafe code', () => {
    const inspect = (
      text: string,
      codePatterns: CodePattern[] = [{ kind: 'broken', source: '(unclosed' }, WRITES_ADDRESS]
    ): ScriptFindings['code'] => inspectScript({ ...NOTHING_TO_FIND, text, codePatterns }).code;

    it('records unsafe code by kind and the code that matched', () => {
      expect(inspect(SHARE_LINK)).toEqual([
        { kind: 'address-into-page', excerpt: `document.write("<a href='"+location.href` },
      ]);
    });

    it('quotes code on one line, however it was laid out', () => {
      expect(inspect('document.write(\n      "<p>" +\n\t\tlocation.href)')).toEqual([
        { kind: 'address-into-page', excerpt: 'document.write( "<p>" + location.href' },
      ]);
    });

    it('cuts the code it quotes off at 200 characters', () => {
      expect(inspect(`eval(${'x'.repeat(500)})`, [{ kind: 'long', source: 'eval\\(x{1,500}' }])).toEqual([
        { kind: 'long', excerpt: `eval(${'x'.repeat(195)}` },
      ]);
    });

    it('records a pattern once, however often it matches', () => {
      expect(inspect(`${SHARE_LINK}${SHARE_LINK}`)).toHaveLength(1);
    });

    it('lets letter case differ only for a pattern that says it may', () => {
      const codePatterns = [
        { kind: 'any case', source: 'accesstoken', ignoreCase: true },
        { kind: 'exact case', source: 'accesstoken' },
      ];

      expect(inspect('sessionStorage.accessToken=t', codePatterns)).toEqual([
        { kind: 'any case', excerpt: 'accessToken' },
      ]);
    });

    it('records none in text that holds none', () => {
      expect(inspect('var a=1;')).toEqual([]);
    });
  });

  describe('looking for a pointer to a source map', () => {
    it.each([
      ['//# sourceMappingURL=app.3f9c.js.map', true],
      ['//@ sourceMappingURL=app.3f9c.js.map\n', true],
      ['var note = "see sourceMappingURL in the docs";', false],
      [`//# sourceMappingURL=app.3f9c.js.map\nvar later = 1;`, false],
    ])('reads a script ending %j as pointing to one: %s', (ending, pointsToMap) => {
      expect(inspectScript({ ...NOTHING_TO_FIND, text: `var a=1;\n${ending}` }).pointsToSourceMap).toBe(pointsToMap);
    });
  });

  // The browser is sent this function's text and rebuilds it in a page, where
  // nothing else of this module exists. An import or an outer variable used
  // inside it would be missing there.
  it('still works when rebuilt from its own text, as the browser rebuilds it', () => {
    const rebuilt = runInNewContext(`(${inspectScript.toString()})`) as typeof inspectScript;

    expect(
      rebuilt({ ...NOTHING_TO_FIND, text: '/*! jQuery v3.6.0 */', contentPatterns: [JQUERY_BANNER] }).hits
    ).toEqual([{ pattern: JQUERY_BANNER, version: '3.6.0' }]);
  });
});
