/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { describeLoadFailure } from './load-failure';

const failure = (code: string): Error => new Error(`page.goto: net::${code} at https://example.com/\nCall log: …`);

describe('describeLoadFailure', () => {
  it.each([
    ['ERR_CERT_DATE_INVALID', /expired or is not yet valid/],
    ['ERR_CERT_AUTHORITY_INVALID', /not issued by an authority browsers trust/],
    ['ERR_CERT_COMMON_NAME_INVALID', /does not cover this host name/],
    ['ERR_CERT_REVOKED', /has been revoked/],
    ['ERR_CERT_WEAK_SIGNATURE_ALGORITHM', /browser rejected the certificate \(ERR_CERT_WEAK_SIGNATURE_ALGORITHM\)/],
  ])('reads %s as a certificate problem', (code, problem) => {
    expect(describeLoadFailure(failure(code))).toEqual({
      kind: 'certificate',
      problem: expect.stringMatching(problem),
    });
  });

  it.each([
    ['ERR_NAME_NOT_RESOLVED', /^Nothing answers at that name\.$/],
    ['ERR_CONNECTION_REFUSED', /refused the connection/],
    ['ERR_CONNECTION_TIMED_OUT', /did not answer in time/],
    ['ERR_SSL_PROTOCOL_ERROR', /secure connection could not be made/],
    ['ERR_SOMETHING_NEW', /could not be loaded \(ERR_SOMETHING_NEW\)/],
  ])('reads %s as unreachable', (code, reason) => {
    expect(describeLoadFailure(failure(code))).toEqual({ kind: 'unreachable', reason: expect.stringMatching(reason) });
  });

  it('reads a navigation timeout as unreachable', () => {
    const timeout = Object.assign(new Error('page.goto: Timeout 30000ms exceeded.'), { name: 'TimeoutError' });

    expect(describeLoadFailure(timeout)).toEqual({
      kind: 'unreachable',
      reason: 'The address did not answer in time.',
    });
  });

  it('says when the address answered with a download instead of a page', () => {
    expect(describeLoadFailure(new Error('page.goto: Download is starting\nCall log: …'))).toEqual({
      kind: 'unreachable',
      reason: 'The address answered with a file download, not a page.',
    });
  });

  it('gives a plain reason for an error it does not recognise', () => {
    expect(describeLoadFailure('boom')).toEqual({ kind: 'unreachable', reason: 'The page could not be loaded.' });
  });

  it('never repeats the raw error text, which can carry Target-supplied content', () => {
    const { reason } = describeLoadFailure(new Error('page.goto: <script>x</script>')) as { reason: string };

    expect(reason).toBe('The page could not be loaded.');
  });
});
