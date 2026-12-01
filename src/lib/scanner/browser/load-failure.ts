/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

export type LoadFailure = { kind: 'certificate'; problem: string } | { kind: 'unreachable'; reason: string };

/** Chromium reports a failed navigation as `net::ERR_…`; the code is the only part read. */
const NET_ERROR = /net::(ERR_[A-Z0-9_]+)/;
const TIMED_OUT = 'The address did not answer in time.';

const CERTIFICATE_PROBLEMS = new Map<string, string>([
  ['ERR_CERT_DATE_INVALID', 'The certificate has expired or is not yet valid.'],
  [
    'ERR_CERT_AUTHORITY_INVALID',
    'The certificate was not issued by an authority browsers trust (it may be self-signed).',
  ],
  ['ERR_CERT_COMMON_NAME_INVALID', 'The certificate does not cover this host name.'],
  ['ERR_CERT_REVOKED', 'The certificate has been revoked.'],
]);

const UNREACHABLE_REASONS = new Map<string, string>([
  ['ERR_NAME_NOT_RESOLVED', 'Nothing answers at that name.'],
  ['ERR_CONNECTION_REFUSED', 'The address refused the connection.'],
  ['ERR_CONNECTION_TIMED_OUT', TIMED_OUT],
  ['ERR_TIMED_OUT', TIMED_OUT],
  ['ERR_SSL_PROTOCOL_ERROR', 'A secure connection could not be made.'],
]);

const describeNetError = (code: string): LoadFailure => {
  if (code.startsWith('ERR_CERT_')) {
    return {
      kind: 'certificate',
      problem: CERTIFICATE_PROBLEMS.get(code) ?? `The browser rejected the certificate (${code}).`,
    };
  }

  return { kind: 'unreachable', reason: UNREACHABLE_REASONS.get(code) ?? `The page could not be loaded (${code}).` };
};

/**
 * Turns a failed navigation into plain words. Only the browser's own error
 * code is used — the raw message is never passed on, so nothing a Target
 * supplied can travel into a Report or a log through it.
 */
export const describeLoadFailure = (error: unknown): LoadFailure => {
  if (!(error instanceof Error)) {
    return { kind: 'unreachable', reason: 'The page could not be loaded.' };
  }

  const code = NET_ERROR.exec(error.message)?.[1];

  if (code !== undefined) {
    return describeNetError(code);
  }

  if (error.message.includes('Download is starting')) {
    return { kind: 'unreachable', reason: 'The address answered with a file download, not a page.' };
  }

  return { kind: 'unreachable', reason: error.name === 'TimeoutError' ? TIMED_OUT : 'The page could not be loaded.' };
};
