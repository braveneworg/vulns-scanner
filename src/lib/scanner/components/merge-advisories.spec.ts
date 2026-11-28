import type { Advisory } from '@/lib/scanner/types/AdvisorySet';

import { mergeAdvisories } from './merge-advisories';

/** As the Retire.js data gives it: a short summary, sometimes a GitHub id beside the CVE, and the range it covers. */
const fromRetire = (overrides: Partial<Advisory> = {}): Advisory => ({
  summary: 'Regex in its jQuery.htmlPrefilter sometimes may introduce XSS',
  severity: 'Medium',
  identifiers: ['CVE-2020-11022', 'GHSA-gxr4-xjj5-5px2'],
  references: ['https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2'],
  range: { atOrAbove: '1.2.0', below: '3.5.0' },
  ...overrides,
});

/** As the NVD gives it: the CVE's own description and identifier, a link to its page, and no range. */
const fromNvd = (id: string, overrides: Partial<Advisory> = {}): Advisory => ({
  summary: `Description of ${id}.`,
  severity: 'Medium',
  identifiers: [id],
  references: [`https://nvd.nist.gov/vuln/detail/${id}`],
  range: null,
  ...overrides,
});

const identifiersOf = (advisories: Advisory[]): string[][] => advisories.map(({ identifiers }) => identifiers);

describe('mergeAdvisories', () => {
  it('keeps every Retire.js Advisory when the NVD lists none', () => {
    const advisories = [fromRetire(), fromRetire({ identifiers: ['CVE-2019-11358'] })];

    expect(mergeAdvisories(advisories, [])).toEqual(advisories);
  });

  it('adds an NVD entry for a CVE the Retire.js data does not name, as the NVD gave it', () => {
    const newer = fromNvd('CVE-2026-0001');

    expect(mergeAdvisories([fromRetire()], [newer])).toEqual([fromRetire(), newer]);
  });

  it('lists a CVE that both name once, keeping the Retire.js summary, Severity and affected range', () => {
    const [merged, ...rest] = mergeAdvisories([fromRetire()], [fromNvd('CVE-2020-11022', { severity: 'High' })]);

    expect([merged, rest]).toEqual([
      expect.objectContaining({
        summary: 'Regex in its jQuery.htmlPrefilter sometimes may introduce XSS',
        severity: 'Medium',
        identifiers: ['CVE-2020-11022', 'GHSA-gxr4-xjj5-5px2'],
        range: { atOrAbove: '1.2.0', below: '3.5.0' },
      }),
      [],
    ]);
  });

  it('recognises the same CVE whichever of its identifiers the Retire.js data lists first', () => {
    const merged = mergeAdvisories(
      [fromRetire({ identifiers: ['GHSA-jpcq-cgw6-v4j6', 'CVE-2020-11023'] })],
      [fromNvd('CVE-2020-11023')]
    );

    expect(identifiersOf(merged)).toEqual([['GHSA-jpcq-cgw6-v4j6', 'CVE-2020-11023']]);
  });

  it('gives that Advisory the date the NVD says CISA listed it as exploited', () => {
    const [merged] = mergeAdvisories(
      [fromRetire({ identifiers: ['CVE-2020-11023'] })],
      [fromNvd('CVE-2020-11023', { knownExploitedSince: '2025-01-23' })]
    );

    expect(merged?.knownExploitedSince).toBe('2025-01-23');
  });

  it('adds the link to the NVD’s page to that Advisory', () => {
    const [merged] = mergeAdvisories([fromRetire()], [fromNvd('CVE-2020-11022')]);

    expect(merged?.references).toEqual([
      'https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2',
      'https://nvd.nist.gov/vuln/detail/CVE-2020-11022',
    ]);
  });

  it('does not list a link twice when the Retire.js data already gives the NVD’s', () => {
    const retire = fromRetire({ references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11022'] });
    const [merged] = mergeAdvisories([retire], [fromNvd('CVE-2020-11022')]);

    expect(merged?.references).toEqual(['https://nvd.nist.gov/vuln/detail/CVE-2020-11022']);
  });

  it('leaves a Retire.js Advisory the NVD does not name as it was', () => {
    const merged = mergeAdvisories([fromRetire()], [fromNvd('CVE-2026-0001', { knownExploitedSince: '2026-02-01' })]);

    expect(merged.find(({ identifiers }) => identifiers.includes('CVE-2020-11022'))).toEqual(fromRetire());
  });

  it('lists Advisories known to be exploited first, then the most serious', () => {
    const merged = mergeAdvisories(
      [fromRetire({ identifiers: ['CVE-2020-0001'], severity: 'High' })],
      [
        fromNvd('CVE-2020-0002', { severity: 'Critical' }),
        fromNvd('CVE-2020-0003', { severity: 'Low', knownExploitedSince: '2024-05-01' }),
        fromNvd('CVE-2020-0004', { severity: 'Critical' }),
      ]
    );

    expect(identifiersOf(merged)).toEqual([['CVE-2020-0003'], ['CVE-2020-0002'], ['CVE-2020-0004'], ['CVE-2020-0001']]);
  });

  it('does not alter the Advisories it was given', () => {
    const retire = [fromRetire()];
    const nvd = [fromNvd('CVE-2020-11022', { knownExploitedSince: '2025-01-23' })];
    const before = structuredClone([retire, nvd]);

    mergeAdvisories(retire, nvd);

    expect([retire, nvd]).toEqual(before);
  });
});
