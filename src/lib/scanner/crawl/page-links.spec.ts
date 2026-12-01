/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { buildObservation } from '@/lib/scanner/test-utils/observation-fixture';

import { crawlableLinks } from './page-links';

const TARGET = 'https://example.com';

const linksFrom = (...links: string[]): string[] => crawlableLinks(buildObservation({ links }), TARGET);

describe('crawlableLinks', () => {
  it('keeps links within the Target', () => {
    expect(linksFrom('https://example.com/about', 'https://example.com/contact?ref=nav')).toEqual([
      'https://example.com/about',
      'https://example.com/contact?ref=nav',
    ]);
  });

  it.each([
    ['another site', 'https://other.example/'],
    ['a subdomain, which is a separate Target', 'https://www.example.com/'],
    ['the same host over another scheme', 'http://example.com/'],
    ['the same host on another port', 'https://example.com:8443/'],
    ['a mail link', 'mailto:someone@example.com'],
    ['a script link', 'javascript:void(0)'],
    ['text that is not an address', 'not a link'],
  ])('drops %s', (_description, link) => {
    expect(linksFrom(link)).toEqual([]);
  });

  it('drops the fragment, so one page is not visited once per anchor', () => {
    expect(linksFrom('https://example.com/docs#install', 'https://example.com/docs#usage')).toEqual([
      'https://example.com/docs',
    ]);
  });

  it('lists each page once, in the order first seen', () => {
    expect(linksFrom('https://example.com/b', 'https://example.com/a', 'https://example.com/b')).toEqual([
      'https://example.com/b',
      'https://example.com/a',
    ]);
  });

  it.each(['report.pdf', 'archive.ZIP', 'photo.jpg', 'movie.mp4', 'setup.exe', 'data.csv'])(
    'drops a link to the file %s, which is not a page',
    (fileName) => {
      expect(linksFrom(`https://example.com/files/${fileName}`)).toEqual([]);
    }
  );

  it('keeps a page whose query string merely mentions a file', () => {
    expect(linksFrom('https://example.com/view?file=report.pdf')).toEqual(['https://example.com/view?file=report.pdf']);
  });
});
