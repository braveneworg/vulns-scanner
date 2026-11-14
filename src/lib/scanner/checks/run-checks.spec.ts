import type { WeaknessFinding } from '@/lib/scanner/types/Finding';
import type { Observation } from '@/lib/scanner/types/Observation';

import { buildObservation, headersWith } from './observation-fixture';
import { CHECK_CATALOGUE, runChecks } from './run-checks';

const findingIds = (observation: Observation): string[] => runChecks([observation]).map(({ checkId }) => checkId);

const findingFor = (observation: Observation, checkId: string): WeaknessFinding | undefined =>
  runChecks([observation]).find((finding) => finding.checkId === checkId);

const evidenceFor = (observation: Observation, checkId: string): string[] =>
  findingFor(observation, checkId)?.sightings.flatMap(({ evidence }) => evidence) ?? [];

describe('runChecks', () => {
  it('reports nothing for a hardened page', () => {
    expect(runChecks([buildObservation()])).toEqual([]);
  });

  it('reports nothing when there are no Observations', () => {
    expect(runChecks([])).toEqual([]);
  });

  it('gives every Check a unique id', () => {
    const ids = CHECK_CATALOGUE.map(({ id }) => id);

    expect(new Set(ids).size).toBe(ids.length);
  });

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

  describe('across several Scanned Pages', () => {
    const bare = { headers: headersWith({}, 'Referrer-Policy', 'X-Content-Type-Options') };

    it('makes one Finding per Check, listing every page that shows it', () => {
      const findings = runChecks([
        buildObservation({ ...bare, pageAddress: 'https://example.com/' }),
        buildObservation({ pageAddress: 'https://example.com/ok' }),
        buildObservation({ ...bare, pageAddress: 'https://example.com/about' }),
      ]);

      expect(
        findings.map(({ checkId, sightings }) => [checkId, sightings.map(({ pageAddress }) => pageAddress)])
      ).toEqual([
        ['missing-x-content-type-options', ['https://example.com/', 'https://example.com/about']],
        ['missing-referrer-policy', ['https://example.com/', 'https://example.com/about']],
      ]);
    });

    it('orders Findings by Severity, most serious first', () => {
      const findings = runChecks([
        buildObservation({
          headers: headersWith({}, 'Referrer-Policy', 'Content-Security-Policy'),
          certificateProblem: 'Self-signed.',
        }),
      ]);

      expect(findings.map(({ severity }) => severity)).toEqual(['Critical', 'Medium', 'Medium', 'Low']);
    });
  });
});
