/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { createHash } from 'node:crypto';

import { type FixtureTarget, page, script, startFixtureTarget } from '@/lib/scanner/test-utils/fixture-target';
import { openInstalledBrowser } from '@/lib/scanner/test-utils/installed-browser';

import type { BrowserSession } from './browser-session';

/**
 * The browser module on a real page: headless Chromium, as in a scan, loading
 * pages a fixture Target on this computer serves. Nothing here stands in for
 * the browser, so what these specs pass is what Chromium does.
 */

const PINNED_SCRIPT = 'window.pinned = true;';
const INTEGRITY = `sha384-${createHash('sha384').update(PINNED_SCRIPT).digest('base64')}`;

describe('openBrowserSession, loading a real page', () => {
  let target: FixtureTarget;
  let session: BrowserSession;

  beforeAll(async () => {
    // The browser first: where it is not installed nothing else is started, and nothing is left open.
    session = await openInstalledBrowser();
    target = await startFixtureTarget();

    target.serve(
      '/forms',
      page(
        '<form action="http://elsewhere.invalid/login"><input name="action" value="login"></form>' +
          '<form action="/search"><input name="action" value="search"></form>'
      )
    );
    target.serve('/form-without-action', page('<form><input name="q"></form>'));
    target.serve('/form-with-no-address', page('<form action="http://["></form><form action="/search"></form>'));
    target.serve(
      '/sign-in-by-get',
      page(
        '<form method="get" action="/search"><input type="text" name="q"></form>' +
          '<form method="get" action="/login"><input type="password" name="password"></form>'
      )
    );
    target.serve(
      '/sign-in-by-post',
      page(
        '<form method="post" action="/login"><input type="password" name="password"></form>' +
          '<form action="/unlock"><input type="password" name="pin"></form>'
      )
    );
    target.serve('/sign-in-shouted', page('<form METHOD="GET" action="/login"><input TYPE="PASSWORD"></form>'));
    target.serve('/plain.js', script('window.plain = true;'));
    target.serve('/pinned.js', script(PINNED_SCRIPT));
    target.serve(
      '/scripts',
      page(`<script src="/plain.js"></script><script src="/pinned.js" integrity="${INTEGRITY}"></script>`)
    );
    target.serve('/shop', page('<p>Welcome to the shop</p><p hidden>Staff only</p>'));
    target.serve('/long', page('x'.repeat(150_000)));

    return async (): Promise<void> => {
      await Promise.all([session.close(), target.close()]);
    };
  });

  describe('recording what the Checks read from a page’s markup', () => {
    it('records where each form submits to, even when a field named action hides the property', async () => {
      await expect(session.loadPage(target.at('/forms'))).resolves.toMatchObject({
        observation: { formActions: ['http://elsewhere.invalid/login', target.at('/search')] },
      });
    });

    it('records the page’s own address for a form with no action, which is where it submits', async () => {
      await expect(session.loadPage(target.at('/form-without-action'))).resolves.toMatchObject({
        observation: { formActions: [target.at('/form-without-action')] },
      });
    });

    it('leaves out a form whose action is not an address', async () => {
      await expect(session.loadPage(target.at('/form-with-no-address'))).resolves.toMatchObject({
        observation: { formActions: [target.at('/search')] },
      });
    });

    it('records where a form that asks for a password and for GET submits to, and no other form', async () => {
      await expect(session.loadPage(target.at('/sign-in-by-get'))).resolves.toMatchObject({
        observation: { passwordFormsUsingGet: [target.at('/login')] },
      });
    });

    it('records none for a page whose password forms ask for POST or name no method', async () => {
      await expect(session.loadPage(target.at('/sign-in-by-post'))).resolves.toMatchObject({
        observation: { passwordFormsUsingGet: [] },
      });
    });

    it('takes a form to ask for GET, and a field to hold a password, in any letter case', async () => {
      await expect(session.loadPage(target.at('/sign-in-shouted'))).resolves.toMatchObject({
        observation: { passwordFormsUsingGet: [target.at('/login')] },
      });
    });

    it('records whether the page has a password field', async () => {
      await expect(session.loadPage(target.at('/sign-in-by-post'))).resolves.toMatchObject({
        observation: { hasPasswordField: true },
      });
    });

    it('records that a page has no password field', async () => {
      await expect(session.loadPage(target.at('/forms'))).resolves.toMatchObject({
        observation: { hasPasswordField: false },
      });
    });

    it('records the scripts that carry no integrity attribute, and not one that does', async () => {
      await expect(session.loadPage(target.at('/scripts'))).resolves.toMatchObject({
        observation: { scriptsLackingIntegrity: [target.at('/plain.js')] },
      });
    });

    it('records the text a visitor sees, not text the page hides', async () => {
      await expect(session.loadPage(target.at('/shop'))).resolves.toMatchObject({
        observation: { visibleText: 'Welcome to the shop' },
      });
    });

    it('cuts the text a visitor sees off at 100,000 characters', async () => {
      await expect(session.loadPage(target.at('/long'))).resolves.toMatchObject({
        observation: { visibleText: 'x'.repeat(100_000) },
      });
    });

    it('leaves the plain-HTTP question unanswered on the Observation, for the scan to fill in', async () => {
      await expect(session.loadPage(target.at('/shop'))).resolves.toMatchObject({
        observation: { plainHttp: 'not-checked' },
      });
    });
  });
});
