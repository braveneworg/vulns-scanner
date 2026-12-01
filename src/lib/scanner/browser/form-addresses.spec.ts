/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { runInNewContext } from 'node:vm';

import { submitAddresses } from './form-addresses';

/**
 * `submitAddresses` runs inside the Scanned Page during a scan. Here it is
 * called as the plain function it is, on stand-ins that have the two things it
 * reads from a form. What a real form does with a field named `action` is
 * tested against real pages, in browser-session.page-markup.browser.spec.ts.
 */

const PAGE = 'https://www.example.com/home';

/** A form as the function sees it: its `action` attribute, and the address relative ones resolve against. */
const form = (action: string | null): HTMLElement =>
  ({ baseURI: PAGE, getAttribute: (name: string) => (name === 'action' ? action : null) }) as HTMLElement;

describe('submitAddresses', () => {
  it('records where each form submits to, resolved as the browser would', () => {
    expect(submitAddresses([form('http://www.example.com/login'), form('/search')])).toEqual([
      'http://www.example.com/login',
      'https://www.example.com/search',
    ]);
  });

  it('records the page’s own address for a form with no action, which is where it submits', () => {
    expect(submitAddresses([form(null)])).toEqual([PAGE]);
  });

  it('leaves out a form whose action is not an address', () => {
    expect(submitAddresses([form('http://['), form('/search')])).toEqual(['https://www.example.com/search']);
  });

  it('records none for a page with no forms', () => {
    expect(submitAddresses([])).toEqual([]);
  });

  // The browser is sent this function's text and rebuilds it in the page, where
  // nothing else of this module exists.
  it('still works when rebuilt from its own text, as the browser rebuilds it', () => {
    const rebuilt = runInNewContext(`(${submitAddresses.toString()})`, { URL }) as typeof submitAddresses;

    expect(rebuilt([form('/search')])).toEqual(['https://www.example.com/search']);
  });
});
