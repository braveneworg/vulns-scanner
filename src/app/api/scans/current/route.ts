/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { HTTP_STATUS } from '@/lib/http-status';
import { cancelActiveScan, getActiveScan } from '@/lib/services/ActiveScanService';

// Internal error text can carry local paths, so only a fixed message leaves the server.
const failure = (error: string): Response =>
  Response.json({ error }, { status: HTTP_STATUS.internalServerError, headers: { 'Cache-Control': 'no-store' } });

/** The scan that is running now and how far it has got, or `{ scan: null }`. */
export function GET(): Response {
  try {
    return Response.json({ scan: getActiveScan() }, { headers: { 'Cache-Control': 'no-store' } });
  } catch {
    return failure('The scan’s progress could not be read.');
  }
}

/**
 * Cancels the running scan. This is a route and not a Server Action because
 * Server Actions from one client run one after another: a cancel action would
 * wait in line behind the very scan it is meant to stop. `src/AGENTS.md`
 * names this exception.
 */
export function DELETE(): Response {
  try {
    return new Response(null, { status: cancelActiveScan() ? HTTP_STATUS.noContent : HTTP_STATUS.notFound });
  } catch {
    return failure('The scan could not be cancelled.');
  }
}
