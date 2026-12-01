/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { type NextRequest, NextResponse } from 'next/server';

import { refuseUnlessLocal } from '@/lib/validation/local-request';

const FORBIDDEN = 403;

/**
 * Runs before every request. The app is a local, single-user tool that will
 * scan loopback and private addresses on request (ADR 0002), so it answers
 * only requests addressed to this computer, and accepts changes only from its
 * own pages. There is deliberately no `matcher`: every path is covered.
 */
export const proxy = (request: NextRequest): Response => {
  const reason = refuseUnlessLocal({
    method: request.method,
    host: request.headers.get('host'),
    forwardedHost: request.headers.get('x-forwarded-host'),
    origin: request.headers.get('origin'),
  });

  return reason === null
    ? NextResponse.next()
    : new Response(reason, { status: FORBIDDEN, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
};
