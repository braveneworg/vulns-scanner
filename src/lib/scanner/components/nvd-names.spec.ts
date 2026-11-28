import { readFileSync } from 'node:fs';
import * as path from 'node:path';

import { cpeNameOf, NVD_PRODUCTS } from './nvd-names';

/** The names the vendored Retire.js data detects software by. */
const retireNames = (): string[] =>
  Object.keys(
    (
      JSON.parse(readFileSync(path.join(process.cwd(), 'data', 'advisories', 'retire-js-repository.json'), 'utf8')) as {
        advisories: Record<string, unknown>;
      }
    ).advisories
  );

describe('cpeNameOf', () => {
  it('names a Detected Component the way the NVD files it, with its version', () => {
    expect(cpeNameOf({ name: 'jquery', version: '3.4.1' })).toBe('cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*');
  });

  it('uses the vendor and product the NVD files it under, not the Retire.js name', () => {
    expect(cpeNameOf({ name: 'moment.js', version: '2.24.0' })).toBe('cpe:2.3:a:momentjs:moment:2.24.0:*:*:*:*:*:*:*');
  });

  it('has no name for software the scanner does not know an NVD name for', () => {
    expect(cpeNameOf({ name: 'sessvars', version: '1.0' })).toBeNull();
  });

  it.each(['jquery-ui-dialog', 'jquery-ui-tooltip', 'react-dom'])(
    'has none for %s, a part of a product the NVD files as a whole',
    (name) => {
      expect(cpeNameOf({ name, version: '1.12.1' })).toBeNull();
    }
  );

  it.each(['3.0.0-rc1', '1.12.4-aem', '2.2.0+build.5', '1..2', '1.2.', '.1.2', ''])(
    'has none for version %j, which a plain NVD name cannot hold',
    (version) => {
      expect(cpeNameOf({ name: 'jquery', version })).toBeNull();
    }
  );

  it('has none for an implausibly long version', () => {
    expect(cpeNameOf({ name: 'jquery', version: Array.from({ length: 20 }, () => '1').join('.') })).toBeNull();
  });
});

describe('NVD_PRODUCTS', () => {
  it('names only software the Retire.js data detects, by the name it detects it by', () => {
    const detected = new Set(retireNames());

    expect([...NVD_PRODUCTS.keys()].filter((name) => !detected.has(name))).toEqual([]);
  });

  it('gives each a plain vendor and product, which is all the NVD lookup will send', () => {
    expect([...NVD_PRODUCTS.values()].filter((product) => !/^[a-z0-9_.-]+:[a-z0-9_.-]+$/.test(product))).toEqual([]);
  });
});
