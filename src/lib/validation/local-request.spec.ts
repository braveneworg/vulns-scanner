/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { refuseUnlessLocal } from './local-request';

interface RequestFacts {
  method?: string;
  host?: string | null;
  forwardedHost?: string | null;
  origin?: string | null;
}

const refusal = ({
  method = 'GET',
  host = 'localhost:3000',
  forwardedHost = null,
  origin = null,
}: RequestFacts): string | null => refuseUnlessLocal({ method, host, forwardedHost, origin });

describe('refuseUnlessLocal', () => {
  describe('the address the request was sent to', () => {
    it.each(['localhost:3000', 'localhost', '127.0.0.1:3000', '[::1]:3000', 'LOCALHOST:3000'])(
      'accepts a request addressed to %s',
      (host) => {
        expect(refusal({ host })).toBeNull();
      }
    );

    it.each([
      ['a name rebound to this machine', 'evil.example:3000'],
      ['this machine’s address on the network', '192.168.1.20:3000'],
      ['a name that only starts like localhost', 'localhost.evil.example:3000'],
      ['a name that only ends like localhost', 'evil-localhost:3000'],
      ['an empty Host', ''],
    ])('refuses a request addressed to %s', (_description, host) => {
      expect(refusal({ host })).toBe('This app only answers requests addressed to this computer.');
    });

    it('refuses a request with no Host at all', () => {
      expect(refusal({ host: null })).toBe('This app only answers requests addressed to this computer.');
    });

    it('refuses a local Host that is contradicted by a forwarded host', () => {
      expect(refusal({ forwardedHost: 'evil.example' })).toBe(
        'This app only answers requests addressed to this computer.'
      );
    });

    it('accepts a forwarded host that is also local', () => {
      expect(refusal({ forwardedHost: 'localhost:3000' })).toBeNull();
    });
  });

  describe('where a request that changes something came from', () => {
    it.each(['POST', 'DELETE', 'PUT', 'PATCH'])('accepts a %s sent by this app’s own page', (method) => {
      expect(refusal({ method, origin: 'http://localhost:3000' })).toBeNull();
    });

    it.each(['POST', 'DELETE'])('refuses a %s sent by another site', (method) => {
      expect(refusal({ method, origin: 'https://evil.example' })).toBe(
        'This app only accepts changes from its own pages.'
      );
    });

    it.each(['POST', 'DELETE'])('refuses a %s that does not say where it came from', (method) => {
      expect(refusal({ method })).toBe('This app only accepts changes from its own pages.');
    });

    it.each(['null', 'not an address', 'file:///tmp/page.html'])('refuses a POST whose Origin is %j', (origin) => {
      expect(refusal({ method: 'POST', origin })).toBe('This app only accepts changes from its own pages.');
    });

    it('accepts a POST from the loopback address when the app was opened by that address', () => {
      expect(refusal({ method: 'POST', host: '127.0.0.1:3000', origin: 'http://127.0.0.1:3000' })).toBeNull();
    });

    it.each(['GET', 'HEAD', 'get'])('does not require an Origin on a %s, which changes nothing', (method) => {
      expect(refusal({ method })).toBeNull();
    });
  });
});
