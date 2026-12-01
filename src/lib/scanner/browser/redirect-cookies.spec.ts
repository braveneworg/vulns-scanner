/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Response } from 'playwright-core';

import { readRedirectCookies } from './redirect-cookies';

vi.mock('server-only', () => ({}));

interface Hop {
  address: string;
  /** Set-Cookie values of the hop's response, or null when the browser kept no response for it. */
  cookies: string[] | null;
}

/** A response reached through the given redirects, earliest first. Only what the reader touches is faked. */
const responseAfter = (hops: Hop[], finalAddress = 'https://www.example.com/home'): Response => {
  const toRequest = (remaining: Hop[]): object | null => {
    const hop = remaining.at(-1);

    if (hop === undefined) {
      return null;
    }

    const { address, cookies } = hop;
    const hopResponse =
      cookies === null
        ? null
        : {
            url: () => address,
            headersArray: () =>
              Promise.resolve([
                { name: 'Location', value: '/next' },
                ...cookies.map((value) => ({ name: 'set-cookie', value })),
              ]),
          };

    return {
      url: () => hop.address,
      response: () => Promise.resolve(hopResponse),
      redirectedFrom: () => toRequest(remaining.slice(0, -1)),
    };
  };

  return { url: () => finalAddress, request: () => ({ redirectedFrom: () => toRequest(hops) }) } as unknown as Response;
};

describe('readRedirectCookies', () => {
  it('reads nothing for a page reached without a redirect', async () => {
    await expect(readRedirectCookies(responseAfter([]))).resolves.toEqual([]);
  });

  it('reads the cookies the Target set on a redirect that led to the page', async () => {
    const response = responseAfter([{ address: 'https://www.example.com/', cookies: ['sid=abc; Path=/'] }]);

    await expect(readRedirectCookies(response)).resolves.toEqual(['sid=abc; Path=/']);
  });

  it('reads every hop of a chain, in the order the redirects happened', async () => {
    const response = responseAfter([
      { address: 'https://www.example.com/', cookies: ['first=1'] },
      { address: 'https://www.example.com/login', cookies: ['second=2', 'third=3'] },
    ]);

    await expect(readRedirectCookies(response)).resolves.toEqual(['first=1', 'second=2', 'third=3']);
  });

  it('leaves out a cookie another origin set on the way, which is not the Target’s to fix', async () => {
    const response = responseAfter([
      { address: 'https://example.com/', cookies: ['apex=1'] },
      { address: 'https://www.example.com/', cookies: ['www=1'] },
    ]);

    await expect(readRedirectCookies(response)).resolves.toEqual(['www=1']);
  });

  it('skips a hop the browser kept no response for', async () => {
    const response = responseAfter([
      { address: 'https://www.example.com/', cookies: null },
      { address: 'https://www.example.com/login', cookies: ['kept=1'] },
    ]);

    await expect(readRedirectCookies(response)).resolves.toEqual(['kept=1']);
  });

  it('gives up on a chain longer than a browser would follow', async () => {
    const endless = Array.from({ length: 40 }, (_unused, index) => ({
      address: `https://www.example.com/${index}`,
      cookies: [`hop${index}=1`],
    }));

    await expect(readRedirectCookies(responseAfter(endless))).resolves.toHaveLength(20);
  });
});
