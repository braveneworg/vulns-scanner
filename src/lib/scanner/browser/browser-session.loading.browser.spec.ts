import {
  type FixtureResponse,
  type FixtureTarget,
  page,
  redirectTo,
  script,
  startFixtureTarget,
} from '@/lib/scanner/test-utils/fixture-target';
import { openInstalledBrowser } from '@/lib/scanner/test-utils/installed-browser';

import type { BrowserSession } from './browser-session';

/**
 * The browser module loading real pages: headless Chromium, as in a scan, and
 * a fixture Target on this computer.
 */

const HTML = { 'content-type': 'text/html; charset=utf-8' };

/** A page whose head matters, which `page` does not let a spec write. */
const document = (head: string, body: string): FixtureResponse => ({
  status: 200,
  headers: HTML,
  body: `<!doctype html><html><head>${head}</head><body>${body}</body></html>`,
});

const LIBRARIES =
  '<script>window.jQuery = { fn: { jquery: "3.4.1" } }; window.Vue = { version: 42 };' +
  ' window.Padded = { version: "9".repeat(500) };</script>';

describe('openBrowserSession, loading a real page', () => {
  let target: FixtureTarget;
  let closed: FixtureTarget;
  let session: BrowserSession;

  const at = (path: string): string => `${target.origin}${path}`;

  beforeAll(async () => {
    [target, closed] = await Promise.all([startFixtureTarget(), startFixtureTarget()]);
    // Nothing listens at this Target's address any more.
    await closed.close();
    session = await openInstalledBrowser({
      runtimeExpressions: [
        'window.jQuery.fn.jquery',
        'window.Vue.version',
        'window.missing.version',
        'window.((',
        'window.Padded.version',
      ],
    });

    // Each cookie a page here sets is scoped to that page's path, so no spec sees another's.
    target.serve('/start', {
      ...redirectTo('/home'),
      headers: { location: '/home', 'set-cookie': 'sid=abc; Path=/start' },
    });
    target.serve('/home', { ...page('<p>Home</p>'), headers: { ...HTML, 'x-served-by': 'the fixture' } });
    target.serve(
      '/policies',
      document(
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
    target.serve('/visit', ({ headers }) => ({
      ...page(`<p>cookies: ${headers.cookie}</p>`),
      headers: { ...HTML, 'set-cookie': 'visit=first; Path=/visit' },
    }));
    target.serve('/download', {
      status: 200,
      headers: { 'content-type': 'application/octet-stream', 'content-disposition': 'attachment; filename="a.bin"' },
      body: 'not a page',
    });
  });

  afterAll(async () => {
    await session.close();
    await target.close();
  });

  describe('a page that answers', () => {
    it.each(['/identity', '/identity.js'])('asks for %s as Chrome would, not as a headless browser', async (path) => {
      await session.loadPage(at('/identity'));

      expect(target.requestsFor(path).at(-1)?.headers).toMatchObject({
        'user-agent': expect.stringMatching(/^(?!.*Headless).* Chrome\/\d+\.0\.0\.0 /),
        'sec-ch-ua': expect.stringMatching(/^(?!.*Headless).*"Google Chrome";v="\d+"/),
        'accept-language': 'en-US,en;q=0.9',
      });
    });

    it('records the address after redirects, the status and the headers', async () => {
      await expect(session.loadPage(at('/start'))).resolves.toMatchObject({
        kind: 'loaded',
        observation: {
          pageAddress: at('/home'),
          statusCode: 200,
          responseHeaders: expect.arrayContaining([{ name: 'x-served-by', value: 'the fixture' }]),
          certificateProblem: null,
          httpsUnavailable: false,
        },
      });
    });

    it('records the cookies the Target set on a redirect that led to the page', async () => {
      await expect(session.loadPage(at('/start'))).resolves.toMatchObject({
        observation: { redirectSetCookies: ['sid=abc; Path=/start'] },
      });
    });

    it('records the policies declared in meta tags, skipping a tag with no content', async () => {
      await expect(session.loadPage(at('/policies'))).resolves.toMatchObject({
        observation: { metaContentSecurityPolicies: ["default-src 'self'"] },
      });
    });

    it('records where the page’s links point, as the browser resolved them', async () => {
      await expect(session.loadPage(at('/links'))).resolves.toMatchObject({
        observation: { links: [at('/about'), 'mailto:hello@example.com'] },
      });
    });

    it('records the addresses of the script files the page loaded', async () => {
      await expect(session.loadPage(at('/scripts'))).resolves.toMatchObject({
        observation: { scriptAddresses: [at('/app.js')] },
      });
    });

    // Of the five expressions the session was given, one answers a number, one
    // throws in the page and one is not JavaScript at all.
    it('asks the running page for each expression and records the text answers, whatever the others do', async () => {
      await expect(session.loadPage(at('/libraries'))).resolves.toMatchObject({
        observation: {
          runtimeValues: [
            { expression: 'window.jQuery.fn.jquery', value: '3.4.1' },
            { expression: 'window.Padded.version', value: expect.any(String) },
          ],
        },
      });
    });

    it('truncates an overlong answer', async () => {
      await expect(session.loadPage(at('/libraries'))).resolves.toMatchObject({
        observation: {
          runtimeValues: expect.arrayContaining([{ expression: 'window.Padded.version', value: '9'.repeat(64) }]),
        },
      });
    });

    it('records no answers from a page that defines none of what was asked for', async () => {
      await expect(session.loadPage(at('/home'))).resolves.toMatchObject({
        observation: { runtimeValues: [] },
      });
    });

    it('loads every page of a scan in one browsing context, as a visitor’s browser would', async () => {
      await session.loadPage(at('/visit'));

      await expect(session.loadPage(at('/visit'))).resolves.toMatchObject({
        observation: { visibleText: 'cookies: visit=first' },
      });
    });
  });

  describe('a page that does not answer', () => {
    it('reports an address nothing listens at unreachable, in plain words', async () => {
      await expect(session.loadPage(`${closed.origin}/`)).resolves.toEqual({
        kind: 'unreachable',
        reason: 'The address refused the connection.',
      });
    });

    it('reports an address that answers with a file download unreachable', async () => {
      await expect(session.loadPage(at('/download'))).resolves.toEqual({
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
