/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import {
  type FixtureTarget,
  HANG_UP,
  page,
  redirectTo,
  script,
  startFixtureTarget,
  withHeaders,
} from './fixture-target';

describe('startFixtureTarget', () => {
  let target: FixtureTarget;

  beforeAll(async () => {
    target = await startFixtureTarget();
  });

  afterAll(async () => {
    await target.close();
  });

  it('listens on this computer only, never on an address another machine can reach', () => {
    expect(target.origin).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
  });

  it('gives the whole address of a path on it', () => {
    expect(target.at('/shop?page=2')).toBe(`${target.origin}/shop?page=2`);
  });

  it('adds headers to an answer and keeps the ones it had', async () => {
    target.serve('/tagged', withHeaders(page(''), { 'x-served-by': 'the fixture' }));

    const { headers } = await fetch(target.at('/tagged'));

    expect([headers.get('content-type'), headers.get('x-served-by')]).toEqual([
      'text/html; charset=utf-8',
      'the fixture',
    ]);
  });

  // A browser sends a request again, once, when a connection it was reusing
  // dies under it. No connection is reused here, so what a spec counts at the
  // Target is what the code under test asked for, whichever spec ran before.
  it('closes the connection after every answer', async () => {
    target.serve('/one-answer', page(''));

    const { headers } = await fetch(target.at('/one-answer'));

    expect(headers.get('connection')).toBe('close');
  });

  it('hangs up without answering on a path told to', async () => {
    target.serve('/hangs-up', HANG_UP);

    await expect(fetch(target.at('/hangs-up'))).rejects.toThrow('fetch failed');
  });

  it('still keeps the request it hung up on', async () => {
    target.serve('/hung-up-on', HANG_UP);

    await fetch(target.at('/hung-up-on')).catch(() => null);

    expect(target.requestsFor('/hung-up-on')).toHaveLength(1);
  });

  it('answers a path with the page it was told to serve there', async () => {
    target.serve('/shop', page('<p>Welcome to the shop</p>'));

    const response = await fetch(`${target.origin}/shop`);

    expect(await response.text()).toBe(
      '<!doctype html><html><head><title>Fixture</title></head><body><p>Welcome to the shop</p></body></html>'
    );
  });

  it('serves a page as HTML', async () => {
    target.serve('/typed', page(''));

    const response = await fetch(`${target.origin}/typed`);

    expect(response.headers.get('content-type')).toBe('text/html; charset=utf-8');
  });

  it('serves a script as JavaScript', async () => {
    target.serve('/app.js', script('window.loaded = true;'));

    const response = await fetch(`${target.origin}/app.js`);

    expect([response.headers.get('content-type'), await response.text()]).toEqual([
      'text/javascript',
      'window.loaded = true;',
    ]);
  });

  it('sends a visitor on to another address', async () => {
    target.serve('/old', redirectTo('http://elsewhere.invalid/new'));

    const response = await fetch(`${target.origin}/old`, { redirect: 'manual' });

    expect([response.status, response.headers.get('location')]).toEqual([302, 'http://elsewhere.invalid/new']);
  });

  it('answers 404 for a path it was told nothing about', async () => {
    const response = await fetch(`${target.origin}/nothing-here`);

    expect(response.status).toBe(404);
  });

  it('lets an answer depend on the request, so a page can show what the browser sent', async () => {
    target.serve('/echo', ({ headers }) => page(`cookie: ${headers.cookie}`));

    const response = await fetch(`${target.origin}/echo`, { headers: { cookie: 'sid=abc' } });

    expect(await response.text()).toContain('cookie: sid=abc');
  });

  it('keeps the requests made for a path, with the headers they carried', async () => {
    target.serve('/watched', page(''));

    await fetch(`${target.origin}/watched`, { headers: { 'user-agent': 'a spec' } });

    expect(target.requestsFor('/watched')).toEqual([
      { path: '/watched', headers: expect.objectContaining({ 'user-agent': 'a spec' }) },
    ]);
  });

  it('keeps no request for a path nobody asked for', () => {
    expect(target.requestsFor('/never-asked')).toEqual([]);
  });

  it('stops answering once it is closed', async () => {
    const closing = await startFixtureTarget();

    await closing.close();

    await expect(fetch(`${closing.origin}/`)).rejects.toThrow('fetch failed');
  });
});
