/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { BRANDED_AS_CHROME, SENT_AS_CHROME } from '@/lib/scanner/test-utils/browser-identity-fixture';
import {
  createUntrustedCertificate,
  type FixtureRequest,
  type FixtureResponse,
  type FixtureTarget,
  page,
  redirectTo,
  script,
  startFixtureTarget,
  withHeaders,
} from '@/lib/scanner/test-utils/fixture-target';
import { openInstalledBrowser } from '@/lib/scanner/test-utils/installed-browser';

import type { BrowserSession } from './browser-session';

/**
 * The browser module against a Target whose certificate a browser distrusts:
 * real headless Chromium, and fixture Targets on this computer. `untrusted`
 * and `alsoUntrusted` speak HTTPS with a certificate no authority issued;
 * `plain` speaks HTTP and has no certificate to distrust. Three ports of one
 * address are three origins and one cookie jar, as they are for a visitor.
 */

const PROBLEM = 'The certificate was not issued by an authority browsers trust (it may be self-signed).';

/** A page that shows the cookies the browser sent for it, and sets one of its own. */
const showCookies =
  (setCookie: string) =>
  ({ headers }: FixtureRequest): FixtureResponse =>
    withHeaders(page(`<p>cookies: ${headers.cookie}</p>`), { 'set-cookie': setCookie });

describe('openBrowserSession, loading a real page with a certificate problem', () => {
  let plain: FixtureTarget;
  let untrusted: FixtureTarget;
  let alsoUntrusted: FixtureTarget;
  let session: BrowserSession;

  beforeAll(async () => {
    const certificate = createUntrustedCertificate();

    [plain, untrusted, alsoUntrusted] = await Promise.all([
      startFixtureTarget(),
      startFixtureTarget(certificate),
      startFixtureTarget(certificate),
    ]);

    untrusted.serve('/', page('<p>Home</p>'));
    untrusted.serve('/about', page('<p>About</p>'));
    untrusted.serve('/presented', page('<p>Presented</p>'));
    untrusted.serve('/legacy', page('<p>Legacy</p>'));
    untrusted.serve('/landing', page('<p>Landing</p>'));
    untrusted.serve('/landing-once', page('<p>Landing</p>'));
    untrusted.serve('/out', redirectTo(plain.at('/home')));
    untrusted.serve('/cookies', showCookies('seen=untrusted; Path=/cookies'));
    untrusted.serve('/robots.txt', {
      status: 200,
      headers: { 'content-type': 'text/plain' },
      body: 'User-agent: *\nDisallow: /private',
    });

    plain.serve('/home', page('<p>Home</p>'));
    plain.serve('/go', redirectTo(untrusted.at('/landing')));
    plain.serve('/go-once', redirectTo(untrusted.at('/landing-once')));
    plain.serve('/cookies', showCookies('sid=plain; Path=/cookies'));
    plain.serve('/borrows-a-script', page(`<p>Borrower</p><script src="${alsoUntrusted.at('/mark.js')}"></script>`));

    alsoUntrusted.serve('/mark.js', script('document.body.append("marked by a script");'));

    return async (): Promise<void> => {
      await Promise.all([plain.close(), untrusted.close(), alsoUntrusted.close()]);
    };
  });

  // What a session distrusts lasts as long as the session, so each spec gets its own.
  beforeEach(async () => {
    session = await openInstalledBrowser();

    return (): Promise<void> => session.close();
  });

  it('continues past it and records the problem on the Observation', async () => {
    await expect(session.loadPage(untrusted.at('/'))).resolves.toMatchObject({
      kind: 'loaded',
      observation: { pageAddress: untrusted.at('/'), certificateProblem: PROBLEM, visibleText: 'Home' },
    });
  });

  it('presents the page it loads past the problem as Chrome too', async () => {
    await session.loadPage(untrusted.at('/presented'));

    // Only this spec asks for the page, and only the load past the problem reaches the Target.
    expect(untrusted.requestsFor('/presented').map(({ headers }) => headers['sec-ch-ua'])).toEqual([
      expect.stringMatching(BRANDED_AS_CHROME),
    ]);
  });

  it('makes the requests it sends outside a page to that Target as Chrome too', async () => {
    await session.loadPage(untrusted.at('/'));
    await session.readRobotsFile(untrusted.origin);

    expect(untrusted.requestsFor('/robots.txt').at(-1)?.headers['user-agent']).toMatch(SENT_AS_CHROME);
  });

  it('records the problem on later pages of the same origin too', async () => {
    await session.loadPage(untrusted.at('/'));

    await expect(session.loadPage(untrusted.at('/about'))).resolves.toMatchObject({
      observation: { pageAddress: untrusted.at('/about'), certificateProblem: PROBLEM },
    });
  });

  it('does not blame a page of another origin for it', async () => {
    await session.loadPage(untrusted.at('/'));

    await expect(session.loadPage(plain.at('/home'))).resolves.toMatchObject({
      observation: { certificateProblem: null },
    });
  });

  it('pins the problem to the origin whose certificate failed, not to where the page ended up', async () => {
    await expect(session.loadPage(untrusted.at('/out'))).resolves.toMatchObject({
      observation: { pageAddress: plain.at('/home'), certificateProblem: null },
    });
  });

  it('records the problem on a page that does end up on the origin whose certificate failed', async () => {
    await session.loadPage(untrusted.at('/out'));

    await expect(session.loadPage(untrusted.at('/legacy'))).resolves.toMatchObject({
      observation: { certificateProblem: PROBLEM },
    });
  });

  it('finds the failed certificate behind a redirect, and continues from there as a visitor would', async () => {
    await expect(session.loadPage(plain.at('/go'))).resolves.toMatchObject({
      kind: 'loaded',
      observation: { pageAddress: untrusted.at('/landing'), certificateProblem: PROBLEM },
    });
  });

  it('does not ask again for the page that sent it there', async () => {
    await session.loadPage(plain.at('/go-once'));

    expect(plain.requestsFor('/go-once')).toHaveLength(1);
  });

  it('goes on validating certificates for every other origin', async () => {
    await session.loadPage(untrusted.at('/'));

    // The borrowed script comes from an origin this scan never went past the certificate of.
    await expect(session.loadPage(plain.at('/borrows-a-script'))).resolves.toMatchObject({
      observation: { visibleText: 'Borrower' },
    });
  });

  it('carries the visitor’s cookies along when it continues past the problem', async () => {
    await session.loadPage(plain.at('/cookies'));

    await expect(session.loadPage(untrusted.at('/cookies'))).resolves.toMatchObject({
      observation: { visibleText: 'cookies: sid=plain' },
    });
  });

  it('carries the cookies set past the problem back to the pages of other origins', async () => {
    await session.loadPage(untrusted.at('/cookies'));

    await expect(session.loadPage(plain.at('/cookies'))).resolves.toMatchObject({
      observation: { visibleText: 'cookies: seen=untrusted' },
    });
  });

  it('keeps those cookies from one page of the distrusted origin to the next', async () => {
    await session.loadPage(untrusted.at('/cookies'));

    await expect(session.loadPage(untrusted.at('/cookies'))).resolves.toMatchObject({
      observation: { visibleText: 'cookies: seen=untrusted' },
    });
  });

  it('reads robots.txt of a distrusted Target once it has continued past its certificate', async () => {
    await session.loadPage(untrusted.at('/'));

    await expect(session.readRobotsFile(untrusted.origin)).resolves.toEqual({
      status: 'found',
      text: 'User-agent: *\nDisallow: /private',
    });
  });
});
