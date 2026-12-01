/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { BRANDED_AS_CHROME, SENT_AS_CHROME } from '@/lib/scanner/test-utils/browser-identity-fixture';
import {
  type FixtureResponse,
  type FixtureTarget,
  HANG_UP,
  page,
  redirectTo,
  script,
  startFixtureTarget,
  withHeaders,
} from '@/lib/scanner/test-utils/fixture-target';
import { openInstalledBrowser } from '@/lib/scanner/test-utils/installed-browser';

import type { BrowserSession } from './browser-session';

/**
 * The browser module loading real pages: headless Chromium, as in a scan, and
 * a fixture Target on this computer.
 */

/** A page whose head matters, which `page` does not let a spec write. */
const pageWithHead = (head: string, body: string): FixtureResponse => ({
  ...page(''),
  body: `<!doctype html><html><head>${head}</head><body>${body}</body></html>`,
});

const LIBRARIES =
  '<script>window.jQuery = { fn: { jquery: "3.4.1" } }; window.Vue = { version: 42 };' +
  ' window.Padded = { version: "9".repeat(500) };</script>';

describe('openBrowserSession, loading a real page', () => {
  let target: FixtureTarget;
  let session: BrowserSession;

  beforeAll(async () => {
    // The browser first: where it is not installed nothing else is started, and nothing is left open.
    session = await openInstalledBrowser({
      runtimeExpressions: [
        'window.jQuery.fn.jquery',
        'window.Vue.version',
        'window.missing.version',
        'window.((',
        'window.Padded.version',
      ],
    });
    target = await startFixtureTarget();

    // Each cookie a page here sets is scoped to that page's path, so no spec sees another's.
    target.serve('/start', withHeaders(redirectTo('/home'), { 'set-cookie': 'sid=abc; Path=/start' }));
    target.serve('/home', withHeaders(page('<p>Home</p>'), { 'x-served-by': 'the fixture' }));
    target.serve(
      '/policies',
      pageWithHead(
        '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">' +
          '<meta http-equiv="content-security-policy">',
        '<p>Policies</p>'
      )
    );
    target.serve(
      '/links',
      page('<a href="/about">About</a><a href="mailto:hello@example.com">Write</a><a>Nowhere</a>')
    );
    target.serve('/app.js', script('window.app = true;'));
    target.serve('/scripts', page('<script src="/app.js"></script><script>window.inline = true;</script>'));
    target.serve('/libraries', page(LIBRARIES));
    target.serve('/identity.js', script('window.identity = true;'));
    target.serve('/identity', page('<script src="/identity.js"></script>'));
    target.serve('/visit', ({ headers }) =>
      withHeaders(page(`<p>cookies: ${headers.cookie}</p>`), { 'set-cookie': 'visit=first; Path=/visit' })
    );
    target.serve('/download', {
      status: 200,
      headers: { 'content-type': 'application/octet-stream', 'content-disposition': 'attachment; filename="a.bin"' },
      body: 'not a page',
    });
    target.serve('/hangs-up', HANG_UP);
    target.serve('/hangs-up-once', HANG_UP);

    return async (): Promise<void> => {
      await Promise.all([session.close(), target.close()]);
    };
  });

  describe('a page that answers', () => {
    it.each(['/identity', '/identity.js'])('asks for %s as Chrome would, not as a headless browser', async (path) => {
      await session.loadPage(target.at('/identity'));

      expect(target.requestsFor(path).at(-1)?.headers).toMatchObject({
        'user-agent': expect.stringMatching(SENT_AS_CHROME),
        'sec-ch-ua': expect.stringMatching(BRANDED_AS_CHROME),
        'accept-language': 'en-US,en;q=0.9',
      });
    });

    it('records the address after redirects, the status and the headers', async () => {
      await expect(session.loadPage(target.at('/start'))).resolves.toMatchObject({
        kind: 'loaded',
        observation: {
          pageAddress: target.at('/home'),
          statusCode: 200,
          responseHeaders: expect.arrayContaining([{ name: 'x-served-by', value: 'the fixture' }]),
          certificateProblem: null,
          httpsUnavailable: false,
        },
      });
    });

    it('records the cookies the Target set on a redirect that led to the page', async () => {
      await expect(session.loadPage(target.at('/start'))).resolves.toMatchObject({
        observation: { redirectSetCookies: ['sid=abc; Path=/start'] },
      });
    });

    it('records the policies declared in meta tags, skipping a tag with no content', async () => {
      await expect(session.loadPage(target.at('/policies'))).resolves.toMatchObject({
        observation: { metaContentSecurityPolicies: ["default-src 'self'"] },
      });
    });

    it('records where the page’s links point, as the browser resolved them', async () => {
      await expect(session.loadPage(target.at('/links'))).resolves.toMatchObject({
        observation: { links: [target.at('/about'), 'mailto:hello@example.com'] },
      });
    });

    it('records the addresses of the script files the page loaded', async () => {
      await expect(session.loadPage(target.at('/scripts'))).resolves.toMatchObject({
        observation: { scriptAddresses: [target.at('/app.js')] },
      });
    });

    // Of the five expressions the session was given, one answers a number, one
    // throws in the page and one is not JavaScript at all.
    it('asks the running page for each expression and records the text answers, whatever the others do', async () => {
      await expect(session.loadPage(target.at('/libraries'))).resolves.toMatchObject({
        observation: {
          runtimeValues: [
            { expression: 'window.jQuery.fn.jquery', value: '3.4.1' },
            { expression: 'window.Padded.version', value: expect.any(String) },
          ],
        },
      });
    });

    it('truncates an overlong answer', async () => {
      await expect(session.loadPage(target.at('/libraries'))).resolves.toMatchObject({
        observation: {
          runtimeValues: expect.arrayContaining([{ expression: 'window.Padded.version', value: '9'.repeat(64) }]),
        },
      });
    });

    it('records no answers from a page that defines none of what was asked for', async () => {
      await expect(session.loadPage(target.at('/home'))).resolves.toMatchObject({
        observation: { runtimeValues: [] },
      });
    });

    it('loads every page of a scan in one browsing context, as a visitor’s browser would', async () => {
      await session.loadPage(target.at('/visit'));

      await expect(session.loadPage(target.at('/visit'))).resolves.toMatchObject({
        observation: { visibleText: 'cookies: visit=first' },
      });
    });
  });

  describe('a page that does not answer', () => {
    it('reports a Target that hangs up unreachable, with the browser’s own name for what happened', async () => {
      await expect(session.loadPage(target.at('/hangs-up'))).resolves.toEqual({
        kind: 'unreachable',
        reason: 'The page could not be loaded (ERR_EMPTY_RESPONSE).',
      });
    });

    it('does not ask again', async () => {
      await session.loadPage(target.at('/hangs-up-once'));

      expect(target.requestsFor('/hangs-up-once')).toHaveLength(1);
    });

    it('reports an address that answers with a file download unreachable', async () => {
      await expect(session.loadPage(target.at('/download'))).resolves.toEqual({
        kind: 'unreachable',
        reason: 'The address answered with a file download, not a page.',
      });
    });
  });

  describe('asking whether plain HTTP is redirected', () => {
    it('answers served-over-http for a Target that was itself reached over HTTP', async () => {
      await expect(session.checkPlainHttp(target.origin)).resolves.toBe('served-over-http');
    });

    it('makes no further request to learn that: loading the entry page already showed it', async () => {
      await session.checkPlainHttp(target.origin);

      expect(target.requestsFor('/')).toEqual([]);
    });
  });
});
