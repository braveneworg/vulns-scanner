/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { NextRequest, NextResponse } from 'next/server';

import { proxy } from './proxy';

const request = (address: string, init: { method?: string; headers?: Record<string, string> } = {}): NextRequest =>
  new NextRequest(address, init);

describe('proxy', () => {
  it('lets through a request addressed to this computer', () => {
    proxy(request('http://localhost:3000/', { headers: { host: 'localhost:3000' } }));

    expect(NextResponse.next).toHaveBeenCalledOnce();
  });

  it('refuses a request addressed to another name with 403 and a plain reason', async () => {
    const response = proxy(request('http://evil.example:3000/', { headers: { host: 'evil.example:3000' } }));

    expect([response.status, await response.text()]).toEqual([
      403,
      'This app only answers requests addressed to this computer.',
    ]);
  });

  it('does not run the app for a refused request', () => {
    proxy(request('http://192.168.1.20:3000/api/reports/x', { headers: { host: '192.168.1.20:3000' } }));

    expect(NextResponse.next).not.toHaveBeenCalled();
  });

  it('refuses a scan started without an Origin, as a hand-built request would be', () => {
    const response = proxy(request('http://localhost:3000/', { method: 'POST', headers: { host: 'localhost:3000' } }));

    expect(response.status).toBe(403);
  });

  it('lets through a scan started from the app’s own page', () => {
    proxy(
      request('http://localhost:3000/', {
        method: 'POST',
        headers: { host: 'localhost:3000', origin: 'http://localhost:3000' },
      })
    );

    expect(NextResponse.next).toHaveBeenCalledOnce();
  });

  it('refuses a cancel sent by another site', () => {
    const response = proxy(
      request('http://localhost:3000/api/scans/current', {
        method: 'DELETE',
        headers: { host: 'localhost:3000', origin: 'https://evil.example' },
      })
    );

    expect(response.status).toBe(403);
  });

  it('refuses a request whose forwarded host is not this computer', () => {
    const response = proxy(
      request('http://localhost:3000/', { headers: { host: 'localhost:3000', 'x-forwarded-host': 'evil.example' } })
    );

    expect(response.status).toBe(403);
  });
});
