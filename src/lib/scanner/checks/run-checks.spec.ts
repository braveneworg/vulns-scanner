import { findingIds } from '@/lib/scanner/test-utils/check-findings';
import { buildObservation, headersWith } from '@/lib/scanner/test-utils/observation-fixture';

import { CHECK_CATALOGUE, runChecks } from './run-checks';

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

  // CONTEXT.md: the thing a scan examines is the Target, never a "site".
  it.each(CHECK_CATALOGUE.map(({ id, explanation, remediation }) => [id, `${explanation} ${remediation}`]))(
    'never calls the Target a site in what %s tells the reader',
    (_id, wording) => {
      expect(wording).not.toMatch(/\b(?:the|this|a) site\b|\bsite’s\b/i);
    }
  );

  it('holds the twenty Checks that were planned', () => {
    expect(CHECK_CATALOGUE).toHaveLength(20);
  });

  it('reports only the Weakness a page shows, across every area of the catalogue', () => {
    const observation = buildObservation({ headers: headersWith({}, 'Referrer-Policy') });

    expect(findingIds(observation)).toEqual(['missing-referrer-policy']);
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
