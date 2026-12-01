/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { execFileSync } from 'node:child_process';
import { createServer, type IncomingHttpHeaders, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createSecureServer } from 'node:https';
import type { AddressInfo } from 'node:net';

/**
 * A Target for specs that drive the real headless browser: a server on this
 * computer that answers each path with what a spec told it to. It listens on
 * 127.0.0.1 only, on a port the system picks, so a spec never reaches a public
 * host and nothing off this machine can reach the fixture.
 */

const LOOPBACK = '127.0.0.1';

export interface FixtureResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

/** A request the fixture Target received. */
export interface FixtureRequest {
  /** The path asked for, with its query string. */
  path: string;
  headers: IncomingHttpHeaders;
}

/** Told to a path in place of a response: the connection is closed without an answer. */
export const HANG_UP = 'hang-up';

/** What a path answers: always the same, according to the request, or not at all. */
export type FixtureAnswer = FixtureResponse | typeof HANG_UP | ((request: FixtureRequest) => FixtureResponse);

export interface FixtureTarget {
  /** Scheme, host and port, with no trailing slash. */
  origin: string;
  /** The whole address of a path on this Target. */
  at: (path: string) => string;
  serve: (path: string, answer: FixtureAnswer) => void;
  /** Every request received for a path so far, oldest first. */
  requestsFor: (path: string) => FixtureRequest[];
  close: () => Promise<void>;
}

/** A private key and the certificate made from it, both as PEM text. */
export interface FixtureCertificate {
  key: string;
  cert: string;
}

const NOT_FOUND: FixtureResponse = { status: 404, headers: { 'content-type': 'text/plain' }, body: 'Not found' };

/** A complete HTML page with the given markup as its body. */
export const page = (body: string): FixtureResponse => ({
  status: 200,
  headers: { 'content-type': 'text/html; charset=utf-8' },
  body: `<!doctype html><html><head><title>Fixture</title></head><body>${body}</body></html>`,
});

export const script = (body: string): FixtureResponse => ({
  status: 200,
  headers: { 'content-type': 'text/javascript' },
  body,
});

export const redirectTo = (address: string): FixtureResponse => ({
  status: 302,
  headers: { location: address },
  body: '',
});

/** The same answer with more headers, for a cookie or a caching rule on top of what a builder sets. */
export const withHeaders = (response: FixtureResponse, headers: Record<string, string>): FixtureResponse => ({
  ...response,
  headers: { ...response.headers, ...headers },
});

/**
 * Makes a certificate for 127.0.0.1 that no authority issued, which is what a
 * browser distrusts about it. The key and the certificate are made by the
 * system's `openssl` and exist only in this process: the key is piped from
 * one command to the next and nothing is written to disk, so there is no key
 * file to commit by mistake. Both are new on every call and worth nothing.
 */
export const createUntrustedCertificate = (): FixtureCertificate => {
  const key = execFileSync('openssl', ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  const cert = execFileSync(
    'openssl',
    [
      'req',
      '-new',
      '-x509',
      '-key',
      '/dev/stdin',
      '-days',
      '1',
      '-subj',
      `/CN=${LOOPBACK}`,
      '-addext',
      `subjectAltName=IP:${LOOPBACK}`,
    ],
    { input: key, encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'] }
  );

  return { key, cert };
};

/**
 * Starts a fixture Target. It speaks plain HTTP unless it is given a
 * certificate, in which case it speaks HTTPS with it. Every path answers 404
 * until `serve` says otherwise.
 */
export const startFixtureTarget = async (certificate?: FixtureCertificate): Promise<FixtureTarget> => {
  const answers = new Map<string, FixtureAnswer>();
  const requests: FixtureRequest[] = [];

  const answer = ({ url, headers, socket }: IncomingMessage, response: ServerResponse): void => {
    const request: FixtureRequest = { path: String(url), headers };
    const chosen = answers.get(request.path) ?? NOT_FOUND;

    requests.push(request);

    if (chosen === HANG_UP) {
      socket.destroy();

      return;
    }

    const { status, headers: responseHeaders, body } = typeof chosen === 'function' ? chosen(request) : chosen;

    // No connection is kept for a later request: see the spec for why.
    response.writeHead(status, { ...responseHeaders, connection: 'close' }).end(body);
  };

  const server = certificate === undefined ? createServer(answer) : createSecureServer(certificate, answer);
  const listening = Promise.withResolvers<void>();

  server.listen(0, LOOPBACK, listening.resolve);
  await listening.promise;

  const { port } = server.address() as AddressInfo;
  const origin = `${certificate === undefined ? 'http' : 'https'}://${LOOPBACK}:${port}`;

  return {
    origin,
    at: (path) => `${origin}${path}`,
    serve: (path, chosen) => {
      answers.set(path, chosen);
    },
    requestsFor: (path) => requests.filter((request) => request.path === path),
    close: async () => {
      const closed = Promise.withResolvers<void>();

      // A browser keeps its connections open; without this the server would wait for them.
      server.closeAllConnections();
      server.close(() => {
        closed.resolve();
      });
      await closed.promise;
    },
  };
};
