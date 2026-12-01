/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { evidenceFor, findingFor, findingIds } from '@/lib/scanner/test-utils/check-findings';
import { buildObservation } from '@/lib/scanner/test-utils/observation-fixture';

const HTTP_PAGE = 'http://example.com/';

describe('page content Checks', () => {
  describe('secrets in script files', () => {
    it('reports a secret at High by kind, masked fragment and script', () => {
      const observation = buildObservation({
        secretSightings: [{ kind: 'AWS access key', masked: 'AKIA…', scriptAddress: 'https://example.com/app.js' }],
      });

      expect(findingFor(observation, 'secret-in-served-code')).toMatchObject({
        area: 'Page content',
        title: 'Secret in served code',
        severity: 'High',
        sightings: [{ evidence: ['AWS access key beginning AKIA… in https://example.com/app.js'] }],
      });
    });
  });

  describe('secrets in the page’s own HTML', () => {
    it('reports a secret written into the page itself, saying so', () => {
      const observation = buildObservation({
        secretSightings: [{ kind: 'AWS access key', masked: 'AKIA…', scriptAddress: null }],
      });

      expect(evidenceFor(observation, 'secret-in-served-code')).toEqual([
        'AWS access key beginning AKIA… in the page’s own HTML',
      ]);
    });
  });

  describe('forms over HTTP', () => {
    it('reports a form that submits to an HTTP address at High', () => {
      const observation = buildObservation({ formActions: ['https://example.com/ok', 'http://example.com/login'] });

      expect(findingFor(observation, 'form-submits-over-http')).toMatchObject({
        severity: 'High',
        sightings: [{ evidence: ['http://example.com/login'] }],
      });
    });

    it('is silent when every form submits over HTTPS', () => {
      expect(findingIds(buildObservation({ formActions: ['https://example.com/login'] }))).toEqual([]);
    });
  });

  describe('password fields over HTTP', () => {
    it('reports a password field on a page served over HTTP at High', () => {
      const observation = buildObservation({ pageAddress: HTTP_PAGE, hasPasswordField: true });

      expect(findingFor(observation, 'password-field-over-http')).toMatchObject({ severity: 'High' });
    });

    it('is silent about a password field on an HTTPS page', () => {
      expect(findingIds(buildObservation({ hasPasswordField: true }))).toEqual([]);
    });
  });

  describe('password forms that submit with GET', () => {
    const CHECK = 'password-form-uses-get';

    it('reports one at Medium, by where it submits', () => {
      const observation = buildObservation({ passwordFormsUsingGet: ['https://example.com/login'] });

      expect(findingFor(observation, CHECK)).toMatchObject({
        area: 'Page content',
        severity: 'Medium',
        confidence: 'Confirmed',
        sightings: [{ evidence: ['https://example.com/login'] }],
      });
    });

    it('lists an address once when several such forms submit to it', () => {
      const observation = buildObservation({
        passwordFormsUsingGet: ['https://example.com/login', 'https://example.com/login'],
      });

      expect(evidenceFor(observation, CHECK)).toEqual(['https://example.com/login']);
    });

    it('is silent about a password field whose form does not ask for GET', () => {
      expect(
        findingIds(buildObservation({ hasPasswordField: true, formActions: ['https://example.com/login'] }))
      ).toEqual([]);
    });
  });

  describe('error details shown', () => {
    it.each([
      ['a Python traceback', 'Oops\nTraceback (most recent call last):\n  File "/srv/app/views.py", line 12'],
      ['a PHP error', 'Fatal error: Uncaught Error: Call to undefined function in /var/www/html/index.php on line 9'],
      ['a database error', 'SQLSTATE[42S02]: Base table or view not found'],
      ['a Java stack trace', 'java.lang.NullPointerException\n\tat com.example.Shop.checkout(Shop.java:88)'],
      ['a .NET error page', "Server Error in '/' Application. System.NullReferenceException: Object reference"],
      ['a Django debug page', "You're seeing this error because you have DEBUG = True in your Django settings file."],
      ['a JavaScript stack trace', 'TypeError: x is not a function\n    at handler (/srv/app/server.js:41:17)'],
    ])('reports %s at Medium, naming what it saw', (_description, visibleText) => {
      expect(findingFor(buildObservation({ visibleText }), 'error-details-shown')).toMatchObject({
        severity: 'Medium',
        sightings: [{ evidence: [expect.stringMatching(/^The page shows /)] }],
      });
    });

    it('does not copy the page’s text into the evidence', () => {
      const visibleText = 'Traceback (most recent call last):\n  File "/home/deploy/secret-project/app.py"';

      expect(JSON.stringify(evidenceFor(buildObservation({ visibleText }), 'error-details-shown'))).not.toContain(
        'secret-project'
      );
    });

    it('is silent about ordinary text that mentions errors', () => {
      const visibleText = 'Our guide explains how to read an error message and what an exception is.';

      expect(findingIds(buildObservation({ visibleText }))).toEqual([]);
    });
  });

  describe('code that may allow DOM-based cross-site scripting', () => {
    const CHECK = 'possible-dom-xss';
    const inScript = {
      kind: 'address-into-page',
      excerpt: `document.write("<a href='"+location.href`,
      scriptAddress: 'https://example.com/app.js',
    };

    it('reports it at High, by where the code is and the code itself', () => {
      expect(findingFor(buildObservation({ codeSightings: [inScript] }), CHECK)).toMatchObject({
        area: 'Page content',
        title: 'Code that may allow DOM-based cross-site scripting',
        severity: 'High',
        sightings: [{ evidence: [`https://example.com/app.js: document.write("<a href='"+location.href`] }],
      });
    });

    it('is Unconfirmed: the scan read the code and did not run it', () => {
      expect(findingFor(buildObservation({ codeSightings: [inScript] }), CHECK)).toMatchObject({
        confidence: 'Unconfirmed',
      });
    });

    it('says so when the code is in the page’s own HTML', () => {
      const observation = buildObservation({
        codeSightings: [{ kind: 'address-into-page', excerpt: 'document.write(location.hash', scriptAddress: null }],
      });

      expect(evidenceFor(observation, CHECK)).toEqual(['The page’s own HTML: document.write(location.hash']);
    });

    it('is silent about unsafe code of another kind', () => {
      const observation = buildObservation({
        codeSightings: [{ kind: 'something-else', excerpt: 'frobnicate(', scriptAddress: null }],
      });

      expect(findingIds(observation)).toEqual([]);
    });
  });

  describe('a sign-in token or password kept in web storage', () => {
    const CHECK = 'credential-in-web-storage';
    const stored = {
      kind: 'stored-credential',
      excerpt: 'localStorage.setItem("access_token"',
      scriptAddress: 'https://example.com/app.js',
    };

    it('reports it at Low, by where the code is and the code itself', () => {
      expect(findingFor(buildObservation({ codeSightings: [stored] }), CHECK)).toMatchObject({
        area: 'Page content',
        severity: 'Low',
        sightings: [{ evidence: ['https://example.com/app.js: localStorage.setItem("access_token"'] }],
      });
    });

    it('is Unconfirmed too: code that is in the file is not thereby code that runs', () => {
      expect(findingFor(buildObservation({ codeSightings: [stored] }), CHECK)).toMatchObject({
        confidence: 'Unconfirmed',
      });
    });

    it('is reported apart from code that may allow cross-site scripting', () => {
      expect(findingIds(buildObservation({ codeSightings: [stored] }))).toEqual([CHECK]);
    });
  });

  describe('scripts from a compromised source', () => {
    const CHECK = 'script-from-compromised-source';

    it('reports a script loaded from polyfill.io at High, by its address', () => {
      const observation = buildObservation({
        scriptAddresses: ['https://example.com/app.js', 'https://cdn.polyfill.io/v3/polyfill.min.js'],
      });

      expect(findingFor(observation, CHECK)).toMatchObject({
        area: 'Page content',
        severity: 'High',
        confidence: 'Confirmed',
        sightings: [{ evidence: ['https://cdn.polyfill.io/v3/polyfill.min.js'] }],
      });
    });

    it.each([
      'https://polyfill.io/v3/polyfill.min.js',
      'http://cdn.polyfill.io/v2/polyfill.js',
      'https://CDN.Polyfill.io/v3/polyfill.min.js',
      'https://cdn.bootcdn.net/ajax/libs/jquery/3.6.0/jquery.min.js',
      'https://cdn.bootcss.com/jquery/3.4.1/jquery.min.js',
      'https://cdn.staticfile.net/vue/2.6.14/vue.min.js',
      'https://cdn.staticfile.org/react/18.2.0/umd/react.production.min.js',
      'https://www.googie-anaiytics.com/ga.js',
    ])('recognises %s', (scriptAddress) => {
      expect(findingIds(buildObservation({ scriptAddresses: [scriptAddress] }))).toContain(CHECK);
    });

    it.each([
      ['a host that only ends with the same letters', 'https://notpolyfill.io/v3/polyfill.min.js'],
      ['a host that only starts with the name', 'https://polyfill.io.example.com/polyfill.min.js'],
      ['another origin’s copy of the same file', 'https://cdnjs.cloudflare.com/polyfill/v3/polyfill.min.js'],
      ['a file that is merely named after it', 'https://example.com/vendor/polyfill.io.js'],
      ['text that is not an address', 'polyfill.io'],
    ])('is silent about %s', (_description, scriptAddress) => {
      expect(findingIds(buildObservation({ scriptAddresses: [scriptAddress] }))).not.toContain(CHECK);
    });

    it('lists a script once, however often the page loads it', () => {
      const address = 'https://cdn.polyfill.io/v3/polyfill.min.js';

      expect(evidenceFor(buildObservation({ scriptAddresses: [address, address] }), CHECK)).toEqual([address]);
    });
  });

  describe('scripts without an integrity hash', () => {
    it('reports a third-party script with no integrity attribute at Low', () => {
      const observation = buildObservation({
        scriptsLackingIntegrity: ['https://example.com/own.js', 'https://cdn.example.net/lib.js'],
      });

      expect(findingFor(observation, 'third-party-script-without-integrity')).toMatchObject({
        severity: 'Low',
        sightings: [{ evidence: ['https://cdn.example.net/lib.js'] }],
      });
    });

    it('is silent about the Target’s own scripts, and about text that is not an address', () => {
      const observation = buildObservation({
        scriptsLackingIntegrity: ['https://example.com/own.js', 'not an address'],
      });

      expect(findingIds(observation)).toEqual([]);
    });
  });

  describe('source maps', () => {
    it('reports a script that points to a source map at Low', () => {
      const observation = buildObservation({ sourceMapScripts: ['https://example.com/app.3f9c.js'] });

      expect(findingFor(observation, 'source-map-exposed')).toMatchObject({
        severity: 'Low',
        sightings: [{ evidence: ['https://example.com/app.3f9c.js'] }],
      });
    });
  });
});
