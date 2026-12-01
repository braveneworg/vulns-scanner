/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { runChecks } from '@/lib/scanner/checks/run-checks';
import { evidenceFor, findingFor, findingIds } from '@/lib/scanner/test-utils/check-findings';
import { buildObservation } from '@/lib/scanner/test-utils/observation-fixture';
import type { Observation } from '@/lib/scanner/types/Observation';

const HTTP_PAGE = 'http://example.com/';

/** A page whose response sets the given cookies, one Set-Cookie header each. */
const pageSetting = (cookies: string[], pageAddress = 'https://example.com/'): Observation => ({
  ...buildObservation({ pageAddress }),
  responseHeaders: [...buildObservation().responseHeaders, ...cookies.map((value) => ({ name: 'Set-Cookie', value }))],
});

describe('cookie Checks', () => {
  it('reports nothing for a hardened page that sets a well-flagged cookie', () => {
    expect(runChecks([pageSetting(['theme=dark; Path=/; Secure; HttpOnly; SameSite=Lax'])])).toEqual([]);
  });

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

  describe('cookies set on a redirect that led to the page', () => {
    it('reports one that lacks an attribute, exactly as if the page had set it', () => {
      const observation = buildObservation({ redirectSetCookies: ['sessionid=abc; Path=/'] });

      expect(findingIds(observation)).toEqual([
        'cookie-without-secure',
        'session-cookie-without-httponly',
        'cookie-without-samesite',
      ]);
    });

    it('lists a cookie once when a redirect and the page both set it', () => {
      const observation = {
        ...pageSetting(['theme=dark; Secure; HttpOnly']),
        redirectSetCookies: ['theme=dark; Secure; HttpOnly'],
      };

      expect(evidenceFor(observation, 'cookie-without-samesite')).toEqual(['theme']);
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
