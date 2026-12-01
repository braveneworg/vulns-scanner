/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { evidenceFor, findingFor, findingIds } from '@/lib/scanner/test-utils/check-findings';
import { buildObservation, headersWith } from '@/lib/scanner/test-utils/observation-fixture';

const HTTP_PAGE = 'http://example.com/';

describe('transport Checks', () => {
  describe('Strict-Transport-Security', () => {
    it('reports an HTTPS page without the header at Medium, under Transport', () => {
      const observation = buildObservation({ headers: headersWith({}, 'Strict-Transport-Security') });

      expect(findingFor(observation, 'missing-hsts')).toMatchObject({ area: 'Transport', severity: 'Medium' });
    });

    it('reports a max-age of zero, which switches the protection off', () => {
      const observation = buildObservation({ headers: headersWith({ 'Strict-Transport-Security': 'max-age=0' }) });

      expect(evidenceFor(observation, 'missing-hsts')).toEqual(['Strict-Transport-Security: max-age=0']);
    });

    it('reports a header with no max-age, which browsers discard', () => {
      const observation = buildObservation({
        headers: headersWith({ 'Strict-Transport-Security': 'includeSubDomains' }),
      });

      expect(findingIds(observation)).toEqual(['missing-hsts']);
    });

    it('is silent on an HTTP page, where browsers ignore the header', () => {
      const observation = buildObservation({
        pageAddress: 'http://example.com/',
        headers: headersWith({}, 'Strict-Transport-Security'),
      });

      expect(findingIds(observation)).not.toContain('missing-hsts');
    });
  });

  describe('transport facts recorded while loading the page', () => {
    it('reports a certificate problem at Critical with the reason', () => {
      const observation = buildObservation({ certificateProblem: 'The certificate expired on 2026-01-01.' });

      expect(findingFor(observation, 'certificate-invalid')).toMatchObject({
        area: 'Transport',
        severity: 'Critical',
        sightings: [{ evidence: ['The certificate expired on 2026-01-01.'] }],
      });
    });

    it('reports a Target with no HTTPS at High', () => {
      const observation = buildObservation({ pageAddress: 'http://example.com/', httpsUnavailable: true });

      expect(findingFor(observation, 'no-https')).toMatchObject({ area: 'Transport', severity: 'High' });
    });
  });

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

    it('reports a Target whose pages are themselves served over plain HTTP', () => {
      const observation = buildObservation({ pageAddress: HTTP_PAGE, plainHttp: 'served-over-http' });

      expect(findingIds(observation)).toContain('http-not-redirected');
    });

    it('is silent when the Target offers no HTTPS at all, which is its own Finding', () => {
      const observation = buildObservation({
        pageAddress: HTTP_PAGE,
        plainHttp: 'served-over-http',
        httpsUnavailable: true,
      });

      expect(findingIds(observation)).not.toContain('http-not-redirected');
    });

    it('does not claim the Target offers HTTPS, which the scan may not know', () => {
      const finding = findingFor(buildObservation({ plainHttp: 'served-over-http' }), 'http-not-redirected');

      expect(finding?.explanation).not.toMatch(/offers HTTPS/);
    });

    it.each(['redirects-to-https', 'unknown', 'not-checked'] as const)(
      'is silent when plain HTTP is %s',
      (plainHttp) => {
        expect(findingIds(buildObservation({ plainHttp }))).toEqual([]);
      }
    );
  });
});
