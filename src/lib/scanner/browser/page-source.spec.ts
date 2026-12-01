/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

// @vitest-environment happy-dom

import { readUnseenSource } from './page-source';

const NO_LIMIT = Number.MAX_SAFE_INTEGER;

/** Makes the document under test the page a Target served. */
const servePage = (head: string, body: string): void => {
  document.head.innerHTML = head;
  document.body.innerHTML = body;
};

describe('readUnseenSource', () => {
  afterEach(() => {
    servePage('', '');
    [...document.childNodes].filter(({ nodeType }) => nodeType === Node.COMMENT_NODE).forEach((node) => node.remove());
    [...document.body.attributes].forEach(({ name }) => document.body.removeAttribute(name));
  });

  it('keeps every tag with its attributes', () => {
    servePage('', '<input type="hidden" name="key" value="hidden-value"><a href="/next" class="more">Next</a>');

    expect(readUnseenSource(NO_LIMIT)).toContain(
      '<input type="hidden" name="key" value="hidden-value">\n<a href="/next" class="more">'
    );
  });

  it('writes an attribute’s value as the page holds it, not escaped for HTML', () => {
    document.body.dataset.page = '{"props":{"region":"eu & us"}}';

    expect(readUnseenSource(NO_LIMIT)).toContain('<body data-page="{"props":{"region":"eu & us"}}">');
  });

  it('keeps the text of every script written into the page, whatever its type', () => {
    servePage(
      '<script>window.config={region:"eu"};</script><script type="application/json">{"build":"41"}</script>',
      ''
    );

    expect(readUnseenSource(NO_LIMIT)).toContain(
      '<script>window.config={region:"eu"};\n<script type="application/json">{"build":"41"}'
    );
  });

  it('keeps comments', () => {
    servePage('', '<!-- deployed by jenkins --><p>Welcome</p>');

    expect(readUnseenSource(NO_LIMIT)).toContain('<!-- deployed by jenkins -->');
  });

  it('keeps comments written outside the html element, which the browser’s own copy of a page leaves out', () => {
    document.insertBefore(document.createComment(' before '), document.documentElement);
    document.append(document.createComment(' after '));

    expect(readUnseenSource(NO_LIMIT)).toMatch(/^<!-- before -->\n<html>[^]*\n<!-- after -->$/);
  });

  it.each([
    ['a heading', '<h1>Quarterly figures</h1>', 'Quarterly figures'],
    ['code shown in a tutorial', '<pre>export KEY=tutorial-value</pre>', 'tutorial-value'],
    ['what is typed into a text area', '<textarea>draft text</textarea>', 'draft text'],
    ['style rules', '<style>.banner { color: red; }</style>', 'color: red'],
  ])('leaves out %s: text that is not script', (_description, body, text) => {
    servePage('', body);

    expect(readUnseenSource(NO_LIMIT)).not.toContain(text);
  });

  it('returns what it read when that is exactly as long as the limit', () => {
    servePage('', '<!-- note -->');
    const source = readUnseenSource(NO_LIMIT) ?? '';

    expect(readUnseenSource(source.length)).toBe(source);
  });

  it('answers null when what it read is longer than the limit', () => {
    servePage('', '<!-- note -->');
    const source = readUnseenSource(NO_LIMIT) ?? '';

    expect(readUnseenSource(source.length - 1)).toBeNull();
  });
});
