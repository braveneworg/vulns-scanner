import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import type { DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { NvdAdvisoryLookup, NvdLookup } from '@/lib/scanner/types/NvdLookup';

import { lookUpComponents } from './look-up-components';

const JQUERY_CPE = 'cpe:2.3:a:jquery:jquery:1.12.4:*:*:*:*:*:*:*';
const LODASH_CPE = 'cpe:2.3:a:lodash:lodash:4.17.15:*:*:*:*:*:*:*';

const SIGHTINGS = [
  { pageAddress: 'https://example.com/', evidence: ['Loaded from https://example.com/jquery-1.12.4.js'] },
];

const component = (name: string, version: string): DetectedComponent => ({ name, version, sightings: SIGHTINGS });

const entry: Advisory = {
  summary: 'Description of CVE-2020-11023.',
  severity: 'Medium',
  identifiers: ['CVE-2020-11023'],
  references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11023'],
  range: null,
  knownExploitedSince: '2025-01-23',
};

const FOUND: NvdLookup = { status: 'found', advisories: [entry], lookedUpAt: '2026-11-28T12:00:00.000Z' };

describe('lookUpComponents', () => {
  it('asks the NVD about each Detected Component by the name the NVD files it under', async () => {
    const lookUp = vi.fn<NvdAdvisoryLookup>(() => Promise.resolve(FOUND));

    await lookUpComponents([component('jquery', '1.12.4'), component('lodash', '4.17.15')], lookUp);

    expect(lookUp.mock.calls).toEqual([[JQUERY_CPE], [LODASH_CPE]]);
  });

  it('records the answer on the component, keeping everything else about it', async () => {
    await expect(lookUpComponents([component('jquery', '1.12.4')], () => Promise.resolve(FOUND))).resolves.toEqual([
      { name: 'jquery', version: '1.12.4', sightings: SIGHTINGS, nvd: FOUND },
    ]);
  });

  it('does not ask about a component it has no NVD name for, and records that', async () => {
    const lookUp = vi.fn<NvdAdvisoryLookup>(() => Promise.resolve(FOUND));
    const [looked] = await lookUpComponents([component('sessvars', '1.0')], lookUp);

    expect([lookUp.mock.calls.length, looked?.nvd]).toEqual([0, { status: 'not-known' }]);
  });

  it('records an answer the NVD could not give', async () => {
    const [looked] = await lookUpComponents([component('jquery', '1.12.4')], () =>
      Promise.resolve({ status: 'unavailable' })
    );

    expect(looked?.nvd).toEqual({ status: 'unavailable' });
  });

  it('records a lookup that throws as one the NVD could not answer, and goes on to the next', async () => {
    const lookUp = vi
      .fn<NvdAdvisoryLookup>()
      .mockRejectedValueOnce(new Error('fetch failed'))
      .mockResolvedValueOnce(FOUND);
    const looked = await lookUpComponents([component('jquery', '1.12.4'), component('lodash', '4.17.15')], lookUp);

    expect(looked.map(({ nvd }) => nvd)).toEqual([{ status: 'unavailable' }, FOUND]);
  });

  it('asks one at a time, because the NVD allows only a few requests at once', async () => {
    let asking = 0;
    let mostAtOnce = 0;
    const lookUp: NvdAdvisoryLookup = async () => {
      asking += 1;
      mostAtOnce = Math.max(mostAtOnce, asking);
      await Promise.resolve();
      asking -= 1;

      return FOUND;
    };

    await lookUpComponents([component('jquery', '1.12.4'), component('lodash', '4.17.15')], lookUp);

    expect(mostAtOnce).toBe(1);
  });

  describe('about components already looked up, as a re-check asks', () => {
    const EARLIER: NvdLookup = { status: 'found', advisories: [], lookedUpAt: '2026-11-14T12:00:00.000Z' };
    const lookedUp = (nvd: DetectedComponent['nvd']): DetectedComponent => ({ ...component('jquery', '1.12.4'), nvd });

    it('replaces the earlier answer with the new one', async () => {
      const [looked] = await lookUpComponents([lookedUp(EARLIER)], () => Promise.resolve(FOUND));

      expect(looked?.nvd).toEqual(FOUND);
    });

    it.each([
      ['answers that it cannot be asked', () => Promise.resolve<NvdLookup>({ status: 'unavailable' })],
      ['throws', () => Promise.reject(new Error('fetch failed'))],
    ])('keeps the earlier answer, with its own date, when the lookup now %s', async (_case, lookUp) => {
      const [looked] = await lookUpComponents([lookedUp(EARLIER)], lookUp);

      expect(looked?.nvd).toEqual(EARLIER);
    });

    it('asks about a component that had no NVD name when it was scanned, once it has one', async () => {
      const [looked] = await lookUpComponents([lookedUp({ status: 'not-known' })], () => Promise.resolve(FOUND));

      expect(looked?.nvd).toEqual(FOUND);
    });

    it('drops an earlier answer once the scanner no longer has an NVD name for the component', async () => {
      const [looked] = await lookUpComponents([{ ...lookedUp(EARLIER), name: 'sessvars' }], () =>
        Promise.resolve(FOUND)
      );

      expect(looked?.nvd).toEqual({ status: 'not-known' });
    });
  });

  it('does not alter the components it was given', async () => {
    const given = [component('jquery', '1.12.4')];
    const before = structuredClone(given);

    await lookUpComponents(given, () => Promise.resolve(FOUND));

    expect(given).toEqual(before);
  });
});
