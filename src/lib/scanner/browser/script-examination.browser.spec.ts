import {
  type FixtureResponse,
  type FixtureTarget,
  page,
  script,
  startFixtureTarget,
} from '@/lib/scanner/test-utils/fixture-target';
import { openInstalledBrowser } from '@/lib/scanner/test-utils/installed-browser';

import type { BrowserSession } from './browser-session';

/**
 * Looking inside served code, in real headless Chromium: the scripts and
 * pages come from a fixture Target on this computer, and the matching runs
 * where a scan runs it, in a blank page of the browser. What the matching
 * makes of a text is specified in script-inspection.spec.ts; these specs are
 * about what only the browser can show.
 */

// Assembled at run time so that no credential-shaped text sits in this file.
const fakeKey = ['AK', 'IA', 'Z'.repeat(16)].join('');
const AWS_KEY = { kind: 'AWS access key', source: 'AKIA[0-9A-Z]{16}' };
const SIGHTED_KEY = { kind: 'AWS access key', masked: 'AKIA…' };
const BANNER = String.raw`/\*! jQuery v([0-9][0-9.a-z_\-]+)`;
const WRITES_ADDRESS = { kind: 'address-into-page', source: String.raw`document\.write\([^;]{0,80}?location\.href` };
const WRITTEN = 'function share(){document.write("<a href=\'"+location.href+"\'>Share</a>")}';
/** One byte more than the scan looks inside. */
const TOO_LONG = 5_000_001;

/** A script the browser asks for again every time a page loads it. */
const uncached = (body: string): FixtureResponse => ({
  ...script(body),
  headers: { 'content-type': 'text/javascript', 'cache-control': 'no-store' },
});

describe('openBrowserSession, looking inside the code a real page serves', () => {
  let target: FixtureTarget;
  /** Looks for libraries, secrets and unsafe code, each with one pattern that does not compile beside it. */
  let session: BrowserSession;
  let secretsOnly: BrowserSession;
  let codeOnly: BrowserSession;
  /** Holds a pattern that never finishes on the text one script here serves. */
  let runaway: BrowserSession;

  const at = (path: string): string => `${target.origin}${path}`;
  const loading = (path: string, script = `${path}.js`): string => `<script src="${script}"></script>`;

  beforeAll(async () => {
    [target, session, secretsOnly, codeOnly, runaway] = await Promise.all([
      startFixtureTarget(),
      openInstalledBrowser({
        contentPatterns: ['(unclosed', BANNER],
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
      openInstalledBrowser({ contentPatterns: ['(x+x+)+y'] }),
    ]);

    target.serve('/library.js', script('var a=1;/*! jQuery v3.6.0 | (c) OpenJS */var b=2;'));
    target.serve('/library', page(loading('/library')));

    target.serve('/site.css', { status: 200, headers: { 'content-type': 'text/css' }, body: '/*! jQuery v1.0.0 */' });
    target.serve('/styled', page('<link rel="stylesheet" href="/site.css"><p>Styled</p>'));

    target.serve('/huge.js', script(`/*! jQuery v3.6.0 */${'x'.repeat(TOO_LONG)}`));
    target.serve('/huge', page(loading('/huge')));

    target.serve('/first', page(loading('/first', '/shared.js')));
    target.serve('/second', page(loading('/second', '/shared.js')));

    target.serve('/slow.js', script(`var x="${'x'.repeat(60)}";`));
    target.serve('/slow', page(loading('/slow')));
    target.serve('/after-slow', page('<p>Still scanning</p>'));

    target.serve('/keyed.js', script(`var config={key:"${fakeKey}"};`));
    target.serve('/keyed', page(loading('/keyed')));
    target.serve('/mapped.js', script('var a=1;\n//# sourceMappingURL=mapped.js.map'));
    target.serve('/mapped', page(loading('/mapped')));

    target.serve('/inline-key', page(`<script>window.config={key:"${fakeKey}"};</script>`));
    target.serve('/commented-key', page(`<!-- staging key: ${fakeKey} -->`));
    target.serve('/attribute-key', page(`<div id="app" data-page='{"props":{"key":"${fakeKey}"}}'></div>`));
    target.serve('/hidden-key', page(`<input type="hidden" name="key" value="${fakeKey}">`));
    target.serve('/shown-key', page(`<p>An access key looks like ${fakeKey}.</p>`));
    target.serve('/both-keys', page(`${loading('/keyed')}<script>var k="${fakeKey}";</script>`));
    target.serve('/inline-library', page('<script>/*! jQuery v3.4.1 */</script>'));
    target.serve('/huge-page', page(`<!-- ${'x'.repeat(TOO_LONG)} -->`));

    target.serve('/writes.js', script(WRITTEN));
    target.serve('/writes', page(loading('/writes')));
    target.serve('/inline-write', page('<a href="#" onclick="document.write(location.href)">Share</a>'));
    target.serve(
      '/both-writes',
      page(`${loading('/writes')}<a href="#" onclick="document.write(location.href)">S</a>`)
    );
    target.serve('/cased.js', script('sessionStorage.accessToken=t'));
    target.serve('/cased', page(loading('/cased')));
  });

  afterAll(async () => {
    await Promise.all([session.close(), secretsOnly.close(), codeOnly.close(), runaway.close(), target.close()]);
  });

  describe('for bundled libraries', () => {
    it('records which pattern matched, the version it captured and the script it was in', async () => {
      await expect(session.loadPage(at('/library'))).resolves.toMatchObject({
        observation: {
          contentMatches: [{ pattern: BANNER, version: '3.6.0', scriptAddress: at('/library.js') }],
          unexaminedScripts: [],
        },
      });
    });

    it('looks only at scripts, not at other files the page loads', async () => {
      await expect(session.loadPage(at('/styled'))).resolves.toMatchObject({
        observation: { contentMatches: [], unexaminedScripts: [] },
      });
    });

    it('does not look inside a script larger than 5 MB, and says which', async () => {
      await expect(session.loadPage(at('/huge'))).resolves.toMatchObject({
        observation: { contentMatches: [], unexaminedScripts: [at('/huge.js')] },
      });
    });

    it('examines a script once per scan: a later page reports what the first one found in it', async () => {
      target.serve('/shared.js', uncached('/*! jQuery v3.6.0 */'));
      await session.loadPage(at('/first'));
      target.serve('/shared.js', uncached('/*! jQuery v3.7.0 */'));

      await expect(session.loadPage(at('/second'))).resolves.toMatchObject({
        observation: { contentMatches: [{ version: '3.6.0', scriptAddress: at('/shared.js') }] },
      });
    });

    it('gives up on a script whose matching does not finish, and says which', async () => {
      await expect(runaway.loadPage(at('/slow'))).resolves.toMatchObject({
        kind: 'loaded',
        observation: { contentMatches: [], unexaminedScripts: [at('/slow.js')] },
      });
    });

    it('goes on scanning after a match it gave up on', async () => {
      await runaway.loadPage(at('/slow'));

      await expect(runaway.loadPage(at('/after-slow'))).resolves.toMatchObject({
        kind: 'loaded',
        observation: { visibleText: 'Still scanning' },
      });
    });
  });

  describe('for secrets and source maps', () => {
    it('records a secret by kind, script and masked beginning only', async () => {
      await expect(session.loadPage(at('/keyed'))).resolves.toMatchObject({
        observation: { secretSightings: [{ ...SIGHTED_KEY, scriptAddress: at('/keyed.js') }] },
      });
    });

    it('never lets the secret itself out of the browser', async () => {
      expect(JSON.stringify(await session.loadPage(at('/both-keys')))).not.toContain(fakeKey);
    });

    it('records a script that ends by pointing to its source map', async () => {
      await expect(session.loadPage(at('/mapped'))).resolves.toMatchObject({
        observation: { sourceMapScripts: [at('/mapped.js')] },
      });
    });

    it('records none for a script that points to no source map', async () => {
      await expect(session.loadPage(at('/keyed'))).resolves.toMatchObject({
        observation: { sourceMapScripts: [] },
      });
    });

    it('looks inside scripts when given only secret patterns', async () => {
      await expect(secretsOnly.loadPage(at('/keyed'))).resolves.toMatchObject({
        observation: { secretSightings: [{ ...SIGHTED_KEY, scriptAddress: at('/keyed.js') }], codeSightings: [] },
      });
    });

    describe('in the page’s own HTML', () => {
      it.each([
        ['a script written into the page', '/inline-key'],
        ['a comment', '/commented-key'],
        ['an attribute', '/attribute-key'],
        ['a hidden field', '/hidden-key'],
      ])('records a secret left in %s, with no script address', async (_description, path) => {
        await expect(session.loadPage(at(path))).resolves.toMatchObject({
          observation: { secretSightings: [{ ...SIGHTED_KEY, scriptAddress: null }] },
        });
      });

      it('does not take text the page shows a visitor for a leaked secret', async () => {
        await expect(session.loadPage(at('/shown-key'))).resolves.toMatchObject({
          observation: { secretSightings: [], unexaminedScripts: [] },
        });
      });

      it('lists secrets from script files and from the page together', async () => {
        await expect(session.loadPage(at('/both-keys'))).resolves.toMatchObject({
          observation: { secretSightings: [{ scriptAddress: at('/keyed.js') }, { scriptAddress: null }] },
        });
      });

      it('does not mistake library text in the page for a bundled library', async () => {
        await expect(session.loadPage(at('/inline-library'))).resolves.toMatchObject({
          observation: { contentMatches: [] },
        });
      });

      it('says so when the page’s own HTML is too large to look inside', async () => {
        await expect(session.loadPage(at('/huge-page'))).resolves.toMatchObject({
          observation: { unexaminedScripts: [at('/huge-page')], secretSightings: [] },
        });
      });
    });
  });

  describe('for unsafe code', () => {
    it('records unsafe code by kind, the code that matched and the script it was in', async () => {
      await expect(session.loadPage(at('/writes'))).resolves.toMatchObject({
        observation: {
          codeSightings: [
            {
              kind: 'address-into-page',
              excerpt: `document.write("<a href='"+location.href`,
              scriptAddress: at('/writes.js'),
            },
          ],
        },
      });
    });

    it('records unsafe code in the page’s own HTML, with no script address', async () => {
      await expect(session.loadPage(at('/inline-write'))).resolves.toMatchObject({
        observation: {
          codeSightings: [{ kind: 'address-into-page', excerpt: 'document.write(location.href', scriptAddress: null }],
        },
      });
    });

    it('lists unsafe code from script files and from the page together', async () => {
      await expect(session.loadPage(at('/both-writes'))).resolves.toMatchObject({
        observation: { codeSightings: [{ scriptAddress: at('/writes.js') }, { scriptAddress: null }] },
      });
    });

    it('lets letter case differ only for a pattern that says it may', async () => {
      await expect(session.loadPage(at('/cased'))).resolves.toMatchObject({
        observation: { codeSightings: [{ kind: 'any case', excerpt: 'accessToken' }] },
      });
    });

    it('looks inside scripts when given only code patterns', async () => {
      await expect(codeOnly.loadPage(at('/writes'))).resolves.toMatchObject({
        observation: { codeSightings: [{ scriptAddress: at('/writes.js') }], secretSightings: [] },
      });
    });

    it('reads the page’s own HTML when given only code patterns', async () => {
      await expect(codeOnly.loadPage(at('/inline-write'))).resolves.toMatchObject({
        observation: { codeSightings: [{ scriptAddress: null }] },
      });
    });

    it('records no unsafe code when it was given no patterns for it', async () => {
      await expect(secretsOnly.loadPage(at('/writes'))).resolves.toMatchObject({
        observation: { codeSightings: [] },
      });
    });
  });
});
