/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import {
  type FixtureResponse,
  type FixtureTarget,
  page,
  script,
  startFixtureTarget,
  withHeaders,
} from '@/lib/scanner/test-utils/fixture-target';
import { AWS_KEY, FAKE_KEY, JQUERY_BANNER, WRITES_ADDRESS } from '@/lib/scanner/test-utils/inspection-fixture';
import { openInstalledBrowser } from '@/lib/scanner/test-utils/installed-browser';

import type { BrowserSession } from './browser-session';

/**
 * Looking inside served code, in real headless Chromium: the scripts and
 * pages come from a fixture Target on this computer, and the matching runs
 * where a scan runs it, in a blank page of the browser. What the matching
 * makes of a text is specified in script-inspection.spec.ts; these specs are
 * about what only the browser can show.
 */

const SIGHTED_KEY = { kind: 'AWS access key', masked: 'AKIA…' };
const WRITTEN = 'function share(){document.write("<a href=\'"+location.href+"\'>Share</a>")}';
/** One byte more than the scan looks inside. */
const TOO_LONG = 5_000_001;

/** A script the browser asks for again every time a page loads it. */
const uncached = (body: string): FixtureResponse => withHeaders(script(body), { 'cache-control': 'no-store' });

/** The markup that has a page load a script file. */
const scriptTag = (path: string): string => `<script src="${path}"></script>`;

describe('openBrowserSession, looking inside the code a real page serves', () => {
  let target: FixtureTarget;
  /** Looks for libraries, secrets and unsafe code, each with one pattern that does not compile beside it. */
  let session: BrowserSession;
  let secretsOnly: BrowserSession;
  let codeOnly: BrowserSession;
  /** Holds a pattern that never finishes on the text one script here serves. */
  let runaway: BrowserSession;

  beforeAll(async () => {
    // One browser first: where it is not installed nothing else is started, and nothing is left open.
    runaway = await openInstalledBrowser({ contentPatterns: ['(x+x+)+y'] });
    [target, session, secretsOnly, codeOnly] = await Promise.all([
      startFixtureTarget(),
      openInstalledBrowser({
        contentPatterns: ['(unclosed', JQUERY_BANNER],
        secretPatterns: [{ kind: 'Broken', source: '(unclosed' }, AWS_KEY],
        codePatterns: [
          { kind: 'broken', source: '(unclosed' },
          WRITES_ADDRESS,
          { kind: 'any case', source: 'accesstoken', ignoreCase: true },
          { kind: 'exact case', source: 'accesstoken' },
        ],
      }),
      openInstalledBrowser({ secretPatterns: [AWS_KEY] }),
      openInstalledBrowser({ codePatterns: [WRITES_ADDRESS] }),
    ]);

    target.serve('/library.js', script('var a=1;/*! jQuery v3.6.0 | (c) OpenJS */var b=2;'));
    target.serve('/library', page(scriptTag('/library.js')));

    target.serve('/site.css', { status: 200, headers: { 'content-type': 'text/css' }, body: '/*! jQuery v1.0.0 */' });
    target.serve('/styled', page('<link rel="stylesheet" href="/site.css"><p>Styled</p>'));

    target.serve('/huge.js', script(`/*! jQuery v3.6.0 */${'x'.repeat(TOO_LONG)}`));
    target.serve('/huge', page(scriptTag('/huge.js')));

    target.serve('/first', page(scriptTag('/shared.js')));
    target.serve('/second', page(scriptTag('/shared.js')));

    target.serve('/slow.js', script(`var x="${'x'.repeat(60)}";`));
    target.serve('/slow', page(scriptTag('/slow.js')));
    target.serve('/after-slow', page('<p>Still scanning</p>'));

    target.serve('/keyed.js', script(`var config={key:"${FAKE_KEY}"};`));
    target.serve('/keyed', page(scriptTag('/keyed.js')));
    target.serve('/mapped.js', script('var a=1;\n//# sourceMappingURL=mapped.js.map'));
    target.serve('/mapped', page(scriptTag('/mapped.js')));

    target.serve('/inline-key', page(`<script>window.config={key:"${FAKE_KEY}"};</script>`));
    target.serve('/commented-key', page(`<!-- staging key: ${FAKE_KEY} -->`));
    target.serve('/attribute-key', page(`<div id="app" data-page='{"props":{"key":"${FAKE_KEY}"}}'></div>`));
    target.serve('/hidden-key', page(`<input type="hidden" name="key" value="${FAKE_KEY}">`));
    target.serve('/shown-key', page(`<p>An access key looks like ${FAKE_KEY}.</p>`));
    target.serve('/both-keys', page(`${scriptTag('/keyed.js')}<script>var k="${FAKE_KEY}";</script>`));
    target.serve('/inline-library', page('<script>/*! jQuery v3.4.1 */</script>'));
    target.serve('/huge-page', page(`<!-- ${'x'.repeat(TOO_LONG)} -->`));

    target.serve('/writes.js', script(WRITTEN));
    target.serve('/writes', page(scriptTag('/writes.js')));
    target.serve('/inline-write', page('<a href="#" onclick="document.write(location.href)">Share</a>'));
    target.serve(
      '/both-writes',
      page(`${scriptTag('/writes.js')}<a href="#" onclick="document.write(location.href)">S</a>`)
    );
    target.serve('/cased.js', script('sessionStorage.accessToken=t'));
    target.serve('/cased', page(scriptTag('/cased.js')));

    return async (): Promise<void> => {
      await Promise.all([session.close(), secretsOnly.close(), codeOnly.close(), runaway.close(), target.close()]);
    };
  });

  describe('for bundled libraries', () => {
    it('records which pattern matched, the version it captured and the script it was in', async () => {
      await expect(session.loadPage(target.at('/library'))).resolves.toMatchObject({
        observation: {
          contentMatches: [{ pattern: JQUERY_BANNER, version: '3.6.0', scriptAddress: target.at('/library.js') }],
          unexaminedScripts: [],
        },
      });
    });

    it('looks only at scripts, not at other files the page loads', async () => {
      await expect(session.loadPage(target.at('/styled'))).resolves.toMatchObject({
        observation: { contentMatches: [], unexaminedScripts: [] },
      });
    });

    it('does not look inside a script larger than 5 MB, and says which', async () => {
      await expect(session.loadPage(target.at('/huge'))).resolves.toMatchObject({
        observation: { contentMatches: [], unexaminedScripts: [target.at('/huge.js')] },
      });
    });

    it('examines a script once per scan: a later page reports what the first one found in it', async () => {
      target.serve('/shared.js', uncached('/*! jQuery v3.6.0 */'));
      await session.loadPage(target.at('/first'));
      target.serve('/shared.js', uncached('/*! jQuery v3.7.0 */'));

      await expect(session.loadPage(target.at('/second'))).resolves.toMatchObject({
        observation: { contentMatches: [{ version: '3.6.0', scriptAddress: target.at('/shared.js') }] },
      });
    });

    it('gives up on a script whose matching does not finish, and says which', async () => {
      await expect(runaway.loadPage(target.at('/slow'))).resolves.toMatchObject({
        kind: 'loaded',
        observation: { contentMatches: [], unexaminedScripts: [target.at('/slow.js')] },
      });
    });

    it('goes on scanning after a match it gave up on', async () => {
      await runaway.loadPage(target.at('/slow'));

      await expect(runaway.loadPage(target.at('/after-slow'))).resolves.toMatchObject({
        kind: 'loaded',
        observation: { visibleText: 'Still scanning' },
      });
    });
  });

  describe('for secrets and source maps', () => {
    it('records a secret by kind, script and masked beginning only', async () => {
      await expect(session.loadPage(target.at('/keyed'))).resolves.toMatchObject({
        observation: { secretSightings: [{ ...SIGHTED_KEY, scriptAddress: target.at('/keyed.js') }] },
      });
    });

    it('never lets the secret itself out of the browser', async () => {
      expect(JSON.stringify(await session.loadPage(target.at('/both-keys')))).not.toContain(FAKE_KEY);
    });

    it('records a script that ends by pointing to its source map', async () => {
      await expect(session.loadPage(target.at('/mapped'))).resolves.toMatchObject({
        observation: { sourceMapScripts: [target.at('/mapped.js')] },
      });
    });

    it('records none for a script that points to no source map', async () => {
      await expect(session.loadPage(target.at('/keyed'))).resolves.toMatchObject({
        observation: { sourceMapScripts: [] },
      });
    });

    it('looks inside scripts when given only secret patterns', async () => {
      await expect(secretsOnly.loadPage(target.at('/keyed'))).resolves.toMatchObject({
        observation: {
          secretSightings: [{ ...SIGHTED_KEY, scriptAddress: target.at('/keyed.js') }],
          codeSightings: [],
        },
      });
    });

    describe('in the page’s own HTML', () => {
      it.each([
        ['a script written into the page', '/inline-key'],
        ['a comment', '/commented-key'],
        ['an attribute', '/attribute-key'],
        ['a hidden field', '/hidden-key'],
      ])('records a secret left in %s, with no script address', async (_description, path) => {
        await expect(session.loadPage(target.at(path))).resolves.toMatchObject({
          observation: { secretSightings: [{ ...SIGHTED_KEY, scriptAddress: null }] },
        });
      });

      it('does not take text the page shows a visitor for a leaked secret', async () => {
        await expect(session.loadPage(target.at('/shown-key'))).resolves.toMatchObject({
          observation: { secretSightings: [], unexaminedScripts: [] },
        });
      });

      it('lists secrets from script files and from the page together', async () => {
        await expect(session.loadPage(target.at('/both-keys'))).resolves.toMatchObject({
          observation: { secretSightings: [{ scriptAddress: target.at('/keyed.js') }, { scriptAddress: null }] },
        });
      });

      it('does not mistake library text in the page for a bundled library', async () => {
        await expect(session.loadPage(target.at('/inline-library'))).resolves.toMatchObject({
          observation: { contentMatches: [] },
        });
      });

      it('says so when the page’s own HTML is too large to look inside', async () => {
        await expect(session.loadPage(target.at('/huge-page'))).resolves.toMatchObject({
          observation: { unexaminedScripts: [target.at('/huge-page')], secretSightings: [] },
        });
      });
    });
  });

  describe('for unsafe code', () => {
    it('records unsafe code by kind, the code that matched and the script it was in', async () => {
      await expect(session.loadPage(target.at('/writes'))).resolves.toMatchObject({
        observation: {
          codeSightings: [
            {
              kind: 'address-into-page',
              excerpt: `document.write("<a href='"+location.href`,
              scriptAddress: target.at('/writes.js'),
            },
          ],
        },
      });
    });

    it('records unsafe code in the page’s own HTML, with no script address', async () => {
      await expect(session.loadPage(target.at('/inline-write'))).resolves.toMatchObject({
        observation: {
          codeSightings: [{ kind: 'address-into-page', excerpt: 'document.write(location.href', scriptAddress: null }],
        },
      });
    });

    it('lists unsafe code from script files and from the page together', async () => {
      await expect(session.loadPage(target.at('/both-writes'))).resolves.toMatchObject({
        observation: { codeSightings: [{ scriptAddress: target.at('/writes.js') }, { scriptAddress: null }] },
      });
    });

    it('lets letter case differ only for a pattern that says it may', async () => {
      await expect(session.loadPage(target.at('/cased'))).resolves.toMatchObject({
        observation: { codeSightings: [{ kind: 'any case', excerpt: 'accessToken' }] },
      });
    });

    it('looks inside scripts when given only code patterns', async () => {
      await expect(codeOnly.loadPage(target.at('/writes'))).resolves.toMatchObject({
        observation: { codeSightings: [{ scriptAddress: target.at('/writes.js') }], secretSightings: [] },
      });
    });

    it('reads the page’s own HTML when given only code patterns', async () => {
      await expect(codeOnly.loadPage(target.at('/inline-write'))).resolves.toMatchObject({
        observation: { codeSightings: [{ scriptAddress: null }] },
      });
    });

    it('records no unsafe code when it was given no patterns for it', async () => {
      await expect(secretsOnly.loadPage(target.at('/writes'))).resolves.toMatchObject({
        observation: { codeSightings: [] },
      });
    });
  });
});
