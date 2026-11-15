import { evidenceFor, findingFor, findingIds } from '@/lib/scanner/test-utils/check-findings';
import { buildObservation } from '@/lib/scanner/test-utils/observation-fixture';

const HTTP_PAGE = 'http://example.com/';

describe('page content Checks', () => {
  describe('secrets in served JavaScript', () => {
    it('reports a secret at High by kind, masked fragment and script', () => {
      const observation = buildObservation({
        secretSightings: [{ kind: 'AWS access key', masked: 'AKIA…', scriptAddress: 'https://example.com/app.js' }],
      });

      expect(findingFor(observation, 'secret-in-javascript')).toMatchObject({
        area: 'Page content',
        severity: 'High',
        sightings: [{ evidence: ['AWS access key beginning AKIA… in https://example.com/app.js'] }],
      });
    });
  });

  describe('secrets in the page’s inline scripts', () => {
    it('reports a secret written into the page itself, saying it was inline', () => {
      const observation = buildObservation({
        secretSightings: [{ kind: 'AWS access key', masked: 'AKIA…', scriptAddress: null }],
      });

      expect(evidenceFor(observation, 'secret-in-javascript')).toEqual([
        'AWS access key beginning AKIA… in an inline script of the page',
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
