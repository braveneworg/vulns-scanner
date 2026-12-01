/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { evidenceFor, findingFor, findingIds } from '@/lib/scanner/test-utils/check-findings';
import { buildObservation, headersWith } from '@/lib/scanner/test-utils/observation-fixture';

describe('header Checks', () => {
  describe('Content-Security-Policy', () => {
    it('reports a page with no policy at Medium', () => {
      const observation = buildObservation({ headers: headersWith({}, 'Content-Security-Policy') });

      expect(findingFor(observation, 'missing-content-security-policy')).toMatchObject({
        kind: 'weakness',
        area: 'Headers',
        severity: 'Medium',
        confidence: 'Confirmed',
      });
    });

    it('does not count a report-only policy as a policy', () => {
      const observation = buildObservation({
        headers: headersWith(
          { 'Content-Security-Policy-Report-Only': "default-src 'self'" },
          'Content-Security-Policy'
        ),
      });

      expect(findingIds(observation)).toContain('missing-content-security-policy');
    });

    it('accepts a policy declared in a meta tag', () => {
      const observation = buildObservation({
        headers: headersWith({ 'X-Frame-Options': 'DENY' }, 'Content-Security-Policy'),
        metaContentSecurityPolicies: ["default-src 'self'"],
      });

      expect(findingIds(observation)).toEqual([]);
    });

    it('finds the header whatever its letter case', () => {
      const observation = buildObservation({
        headers: headersWith(
          { 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" },
          'Content-Security-Policy'
        ),
      });

      expect(findingIds(observation)).toEqual([]);
    });
  });

  describe('permissive Content-Security-Policy', () => {
    it.each([
      ["script-src 'self' 'unsafe-inline'; frame-ancestors 'none'", "script-src 'self' 'unsafe-inline'"],
      ["script-src *; frame-ancestors 'none'", 'script-src *'],
      ["script-src https:; frame-ancestors 'none'", 'script-src https:'],
      ["default-src 'self' 'unsafe-inline'; frame-ancestors 'none'", "default-src 'self' 'unsafe-inline'"],
    ])('reports %s at Low, quoting the directive', (policy, directive) => {
      const observation = buildObservation({ headers: headersWith({ 'Content-Security-Policy': policy }) });

      expect(findingFor(observation, 'permissive-content-security-policy')).toMatchObject({
        severity: 'Low',
        sightings: [{ evidence: [directive] }],
      });
    });

    it('reports a policy that places no limit on scripts at all', () => {
      const observation = buildObservation({
        headers: headersWith({ 'Content-Security-Policy': "frame-ancestors 'none'" }),
      });

      expect(evidenceFor(observation, 'permissive-content-security-policy')).toEqual([
        'The policy has no script-src or default-src directive.',
      ]);
    });

    it("accepts 'unsafe-inline' beside a nonce, where browsers ignore it", () => {
      const observation = buildObservation({
        headers: headersWith({
          'Content-Security-Policy': "script-src 'nonce-abc123' 'unsafe-inline'; frame-ancestors 'none'",
        }),
      });

      expect(findingIds(observation)).toEqual([]);
    });

    it('lets script-src take precedence over default-src', () => {
      const observation = buildObservation({
        headers: headersWith({
          'Content-Security-Policy': "default-src *; script-src 'self'; frame-ancestors 'none'",
        }),
      });

      expect(findingIds(observation)).toEqual([]);
    });

    it('is silent when there is no policy, which is its own Finding', () => {
      const observation = buildObservation({ headers: headersWith({}, 'Content-Security-Policy') });

      expect(findingIds(observation)).not.toContain('permissive-content-security-policy');
    });
  });

  describe('clickjacking protection', () => {
    it('reports a page with neither X-Frame-Options nor frame-ancestors at Medium', () => {
      const observation = buildObservation({
        headers: headersWith({ 'Content-Security-Policy': "default-src 'self'" }),
      });

      expect(findingFor(observation, 'missing-clickjacking-protection')).toMatchObject({ severity: 'Medium' });
    });

    it.each(['DENY', 'sameorigin'])('accepts X-Frame-Options: %s', (value) => {
      const observation = buildObservation({
        headers: headersWith({ 'Content-Security-Policy': "default-src 'self'", 'X-Frame-Options': value }),
      });

      expect(findingIds(observation)).toEqual([]);
    });

    it('does not accept an X-Frame-Options value browsers ignore', () => {
      const observation = buildObservation({
        headers: headersWith({
          'Content-Security-Policy': "default-src 'self'",
          'X-Frame-Options': 'ALLOW-FROM https://a.example',
        }),
      });

      expect(evidenceFor(observation, 'missing-clickjacking-protection')).toEqual([
        'X-Frame-Options: ALLOW-FROM https://a.example',
      ]);
    });

    it('does not accept frame-ancestors from a meta tag, where browsers ignore it', () => {
      const observation = buildObservation({
        headers: headersWith({}, 'Content-Security-Policy'),
        metaContentSecurityPolicies: ["default-src 'self'; frame-ancestors 'none'"],
      });

      expect(findingIds(observation)).toEqual(['missing-clickjacking-protection']);
    });
  });

  describe('X-Content-Type-Options', () => {
    it('reports a missing header at Low', () => {
      const observation = buildObservation({ headers: headersWith({}, 'X-Content-Type-Options') });

      expect(findingFor(observation, 'missing-x-content-type-options')).toMatchObject({ severity: 'Low' });
    });

    it('reports a value other than nosniff', () => {
      const observation = buildObservation({ headers: headersWith({ 'X-Content-Type-Options': 'sniff' }) });

      expect(evidenceFor(observation, 'missing-x-content-type-options')).toEqual(['X-Content-Type-Options: sniff']);
    });
  });

  describe('Referrer-Policy', () => {
    it('reports a missing header at Low', () => {
      const observation = buildObservation({ headers: headersWith({}, 'Referrer-Policy') });

      expect(findingFor(observation, 'missing-referrer-policy')).toMatchObject({ severity: 'Low' });
    });
  });

  describe('version disclosure', () => {
    it.each([
      ['Server', 'Apache/2.4.41 (Ubuntu)'],
      ['X-Powered-By', 'PHP/8.1.2'],
      ['X-AspNet-Version', '4.0.30319'],
      ['X-AspNetMvc-Version', '5.2'],
    ])('reports %s: %s at Low, quoting the header', (name, value) => {
      const observation = buildObservation({ headers: headersWith({ [name]: value }) });

      expect(findingFor(observation, 'version-disclosed')).toMatchObject({
        severity: 'Low',
        sightings: [{ evidence: [`${name}: ${value}`] }],
      });
    });

    it('is silent about a product name with no version', () => {
      const observation = buildObservation({
        headers: headersWith({ Server: 'cloudflare', 'X-Powered-By': 'Express' }),
      });

      expect(findingIds(observation)).toEqual([]);
    });
  });
});
