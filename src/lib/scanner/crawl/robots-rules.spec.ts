/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { isCrawlAllowed, parseRobotsRules } from './robots-rules';

const allowed = (robotsText: string, path: string): boolean => isCrawlAllowed(parseRobotsRules(robotsText), path);

describe('robots rules', () => {
  it('allows everything when the file is empty', () => {
    expect(allowed('', '/anything')).toBe(true);
  });

  it('refuses a path under a Disallow rule for all crawlers', () => {
    expect(allowed('User-agent: *\nDisallow: /private', '/private/report.html')).toBe(false);
  });

  it('allows a path no rule mentions', () => {
    expect(allowed('User-agent: *\nDisallow: /private', '/public')).toBe(true);
  });

  it('refuses everything under Disallow: /', () => {
    expect(allowed('User-agent: *\nDisallow: /', '/')).toBe(false);
  });

  it('treats an empty Disallow as allowing everything', () => {
    expect(allowed('User-agent: *\nDisallow:', '/anything')).toBe(true);
  });

  it('lets the longer of two matching rules win', () => {
    const robotsText = 'User-agent: *\nDisallow: /docs\nAllow: /docs/public';

    expect([allowed(robotsText, '/docs/public/a'), allowed(robotsText, '/docs/internal')]).toEqual([true, false]);
  });

  it('lets Allow win a tie', () => {
    expect(allowed('User-agent: *\nDisallow: /a\nAllow: /a', '/a')).toBe(true);
  });

  it('ignores rules written for a named crawler', () => {
    expect(allowed('User-agent: Googlebot\nDisallow: /', '/page')).toBe(true);
  });

  it('applies a group that names several crawlers including all', () => {
    expect(allowed('User-agent: Googlebot\nUser-agent: *\nDisallow: /x', '/x')).toBe(false);
  });

  it('merges every group written for all crawlers', () => {
    const robotsText = 'User-agent: *\nDisallow: /a\n\nUser-agent: Bingbot\nDisallow: /\n\nUser-agent: *\nDisallow: /b';

    expect([allowed(robotsText, '/a'), allowed(robotsText, '/b'), allowed(robotsText, '/c')]).toEqual([
      false,
      false,
      true,
    ]);
  });

  it('reads field names and line endings loosely', () => {
    expect(allowed('USER-AGENT : *\r\n  disallow :  /Private  # staff only\r\n', '/Private/x')).toBe(false);
  });

  it('ignores comments, unknown fields and lines with no colon', () => {
    expect(allowed('# hello\nSitemap: https://example.com/s.xml\nnonsense\nUser-agent: *\nCrawl-delay: 5', '/a')).toBe(
      true
    );
  });

  it('ignores rules that appear before any User-agent line', () => {
    expect(allowed('Disallow: /\nUser-agent: *\nDisallow: /x', '/page')).toBe(true);
  });

  describe('wildcards', () => {
    it('matches * against any run of characters', () => {
      const robotsText = 'User-agent: *\nDisallow: /*/edit';

      expect([allowed(robotsText, '/posts/12/edit'), allowed(robotsText, '/posts/12')]).toEqual([false, true]);
    });

    it('needs every literal piece between wildcards to appear, in order', () => {
      const robotsText = 'User-agent: *\nDisallow: /a*b*c';

      expect([allowed(robotsText, '/a-b-c'), allowed(robotsText, '/a-c-b'), allowed(robotsText, '/a-x-c')]).toEqual([
        false,
        true,
        true,
      ]);
    });

    it('matches the query string too', () => {
      expect(allowed('User-agent: *\nDisallow: /*?session=', '/cart?session=abc')).toBe(false);
    });

    it('anchors a rule ending in $ to the end of the path', () => {
      const robotsText = 'User-agent: *\nDisallow: /*.pdf$';

      expect([allowed(robotsText, '/files/a.pdf'), allowed(robotsText, '/files/a.pdf.html')]).toEqual([false, true]);
    });

    it('survives a rule made of many wildcards without slowing down', () => {
      const robotsText = `User-agent: *\nDisallow: /${'*a'.repeat(40)}$`;

      expect(allowed(robotsText, `/${'a'.repeat(200)}b`)).toBe(true);
    });
  });
});
