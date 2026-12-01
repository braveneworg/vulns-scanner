/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { enteredAddressSchema, parseEnteredAddress } from './entered-address';

const candidatesFor = (input: unknown): string[] => {
  const result = parseEnteredAddress(input);

  return result.success ? result.data.candidates : [];
};

const errorFor = (input: unknown): string => {
  const result = parseEnteredAddress(input);

  return result.success ? '' : result.error;
};

describe('parseEnteredAddress', () => {
  describe('when no scheme is typed', () => {
    it('tries HTTPS first and HTTP second', () => {
      expect(candidatesFor('example.com')).toEqual(['https://example.com/', 'http://example.com/']);
    });

    it('records that no scheme was typed', () => {
      expect(parseEnteredAddress('example.com')).toMatchObject({ success: true, data: { schemeTyped: false } });
    });

    it('keeps a typed path and query as the entry page', () => {
      expect(candidatesFor('example.com/login?next=home')).toEqual([
        'https://example.com/login?next=home',
        'http://example.com/login?next=home',
      ]);
    });

    it('reads a trailing number after a colon as a port, not a scheme', () => {
      expect(candidatesFor('localhost:3000')).toEqual(['https://localhost:3000/', 'http://localhost:3000/']);
    });

    it('accepts a host with a port and a path', () => {
      expect(candidatesFor('example.com:8080/admin')).toEqual([
        'https://example.com:8080/admin',
        'http://example.com:8080/admin',
      ]);
    });

    it('accepts a private address, because the tool is local and single-user', () => {
      expect(candidatesFor('192.168.1.10')).toEqual(['https://192.168.1.10/', 'http://192.168.1.10/']);
    });

    it('ignores surrounding whitespace', () => {
      expect(candidatesFor('  example.com \n')).toEqual(['https://example.com/', 'http://example.com/']);
    });

    it('drops a fragment, which a browser never sends', () => {
      expect(candidatesFor('example.com/docs#install')).toEqual([
        'https://example.com/docs',
        'http://example.com/docs',
      ]);
    });
  });

  describe('when a scheme is typed', () => {
    it('honours HTTP without adding an HTTPS attempt', () => {
      expect(candidatesFor('http://example.com')).toEqual(['http://example.com/']);
    });

    it('honours HTTPS without adding an HTTP fallback', () => {
      expect(candidatesFor('https://example.com/a')).toEqual(['https://example.com/a']);
    });

    it('accepts an upper-case scheme', () => {
      expect(candidatesFor('HTTPS://Example.com')).toEqual(['https://example.com/']);
    });

    it('records that a scheme was typed', () => {
      expect(parseEnteredAddress('http://example.com')).toMatchObject({ success: true, data: { schemeTyped: true } });
    });
  });

  it('returns what the user typed, trimmed, as the Entered Address', () => {
    expect(parseEnteredAddress(' example.com/a ')).toMatchObject({
      success: true,
      data: { enteredAddress: 'example.com/a' },
    });
  });

  describe('refusals', () => {
    it.each(['file:///etc/passwd', 'ftp://example.com', 'javascript:alert(1)', 'data:text/html,hi', 'mailto:a@b.co'])(
      'refuses the non-web scheme in %s',
      (input) => {
        expect(errorFor(input)).toMatch(/only http and https/i);
      }
    );

    it('refuses an empty address', () => {
      expect(errorFor('   ')).toMatch(/enter a web address/i);
    });

    it('refuses a value that is not text', () => {
      expect(errorFor(42)).toMatch(/enter a web address/i);
    });

    it('refuses text that is not a web address', () => {
      expect(errorFor('not a site')).toMatch(/not a valid web address/i);
    });

    it('refuses a scheme with no host', () => {
      expect(errorFor('https://')).toMatch(/not a valid web address/i);
    });

    it('refuses an address that embeds a user name or password', () => {
      expect(errorFor('https://admin:hunter2@example.com')).toMatch(/user name or password/i);
    });

    it('does not echo an embedded password back in the error', () => {
      expect(errorFor('https://admin:hunter2@example.com')).not.toContain('hunter2');
    });

    it('refuses an address longer than the limit', () => {
      expect(errorFor(`example.com/${'a'.repeat(2100)}`)).toMatch(/too long/i);
    });
  });
});

describe('enteredAddressSchema', () => {
  it('accepts an address without a scheme', () => {
    expect(enteredAddressSchema.safeParse('example.com').success).toBe(true);
  });

  it('reports the refusal reason as the validation message', () => {
    const result = enteredAddressSchema.safeParse('file:///etc/passwd');

    expect(result.error?.issues[0]?.message).toMatch(/only http and https/i);
  });
});
