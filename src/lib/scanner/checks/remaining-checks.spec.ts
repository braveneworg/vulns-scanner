import type { WeaknessFinding } from '@/lib/scanner/types/Finding';
import type { Observation } from '@/lib/scanner/types/Observation';

import { buildObservation, headersWith } from './observation-fixture';
import { CHECK_CATALOGUE, runChecks } from './run-checks';

const HTTP_PAGE = 'http://example.com/';

const findingIds = (observation: Observation): string[] => runChecks([observation]).map(({ checkId }) => checkId);

const findingFor = (observation: Observation, checkId: string): WeaknessFinding | undefined =>
  runChecks([observation]).find((finding) => finding.checkId === checkId);

const evidenceFor = (observation: Observation, checkId: string): string[] =>
  findingFor(observation, checkId)?.sightings.flatMap(({ evidence }) => evidence) ?? [];

/** A page whose response sets the given cookies, one Set-Cookie header each. */
const pageSetting = (cookies: string[], pageAddress = 'https://example.com/'): Observation => ({
  ...buildObservation({ pageAddress }),
  responseHeaders: [...buildObservation().responseHeaders, ...cookies.map((value) => ({ name: 'Set-Cookie', value }))],
});

const HARDENED_COOKIE = 'theme=dark; Path=/; Secure; HttpOnly; SameSite=Lax';

describe('the full catalogue', () => {
  it('holds the twenty Checks that were planned', () => {
    expect(CHECK_CATALOGUE).toHaveLength(20);
  });

  it('reports nothing for a hardened page that sets a well-flagged cookie', () => {
    expect(runChecks([pageSetting([HARDENED_COOKIE])])).toEqual([]);
  });
});

describe('transport', () => {
  describe('scripts loaded over HTTP', () => {
    it('reports an HTTPS page that loads a script over HTTP at High, naming the script', () => {
      const observation = buildObservation({
        scriptAddresses: ['https://example.com/app.js', 'http://cdn.example.net/lib.js'],
      });

      expect(findingFor(observation, 'http-script-on-https-page')).toMatchObject({
        area: 'Transport',
        severity: 'High',
        sightings: [{ evidence: ['http://cdn.example.net/lib.js'] }],
      });
    });

    it('is silent on an HTTP page, where missing HTTPS is already the Finding', () => {
      const observation = buildObservation({ pageAddress: HTTP_PAGE, scriptAddresses: ['http://example.com/app.js'] });

      expect(findingIds(observation)).not.toContain('http-script-on-https-page');
    });
  });

  describe('plain HTTP not redirected', () => {
    it('reports a Target that answers plain HTTP without redirecting to HTTPS, at Medium', () => {
      expect(findingFor(buildObservation({ plainHttp: 'served-over-http' }), 'http-not-redirected')).toMatchObject({
        area: 'Transport',
        severity: 'Medium',
      });
    });

    it.each(['redirects-to-https', 'unknown', 'not-checked'] as const)(
      'is silent when plain HTTP is %s',
      (plainHttp) => {
        expect(findingIds(buildObservation({ plainHttp }))).toEqual([]);
      }
    );
  });
});

describe('cookies', () => {
  describe('Secure', () => {
    it('reports a cookie without Secure at Medium, by name only', () => {
      const observation = pageSetting(['theme=dark; Path=/; HttpOnly; SameSite=Lax']);

      expect(findingFor(observation, 'cookie-without-secure')).toMatchObject({
        area: 'Cookies',
        severity: 'Medium',
        sightings: [{ evidence: ['theme'] }],
      });
    });

    it('never puts a cookie’s value in the evidence', () => {
      const observation = pageSetting(['sessionid=s3cr3t-value-123; Path=/']);

      expect(JSON.stringify(runChecks([observation]))).not.toContain('s3cr3t-value-123');
    });

    it('is silent on an HTTP page, where a cookie cannot usefully be marked Secure', () => {
      const observation = pageSetting(['theme=dark; SameSite=Lax; HttpOnly'], HTTP_PAGE);

      expect(findingIds(observation)).not.toContain('cookie-without-secure');
    });

    it('reads attributes whatever their letter case and spacing', () => {
      expect(runChecks([pageSetting(['theme=dark;secure ;  HTTPONLY;samesite=strict'])])).toEqual([]);
    });
  });

  describe('HttpOnly on session cookies', () => {
    it.each(['sessionid', 'PHPSESSID', 'JSESSIONID', 'connect.sid', 'auth_token', 'ASP.NET_SessionId', 'jwt'])(
      'reports the session cookie %s without HttpOnly at Medium',
      (name) => {
        const observation = pageSetting([`${name}=abc; Secure; SameSite=Lax`]);

        expect(findingFor(observation, 'session-cookie-without-httponly')).toMatchObject({
          severity: 'Medium',
          sightings: [{ evidence: [name] }],
        });
      }
    );

    it('is silent about a cookie that is not a session cookie', () => {
      const observation = pageSetting(['theme=dark; Secure; SameSite=Lax']);

      expect(findingIds(observation)).toEqual([]);
    });
  });

  describe('SameSite', () => {
    it('reports a cookie without SameSite at Low', () => {
      const observation = pageSetting(['theme=dark; Secure; HttpOnly']);

      expect(findingFor(observation, 'cookie-without-samesite')).toMatchObject({
        severity: 'Low',
        sightings: [{ evidence: ['theme'] }],
      });
    });
  });

  it('lists each cookie once when several are set, and skips a malformed header', () => {
    const observation = pageSetting([
      'a=1; Secure; HttpOnly',
      'b=2; Secure; HttpOnly',
      '; Secure',
      'a=3; Secure; HttpOnly',
    ]);

    expect(evidenceFor(observation, 'cookie-without-samesite')).toEqual(['a', 'b']);
  });
});

describe('page content', () => {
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

describe('interaction with the earlier Checks', () => {
  it('still reports only the header Weaknesses for a bare page', () => {
    const observation = buildObservation({ headers: headersWith({}, 'Referrer-Policy') });

    expect(findingIds(observation)).toEqual(['missing-referrer-policy']);
  });
});
