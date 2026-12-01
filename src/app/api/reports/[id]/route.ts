/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { HTTP_STATUS } from '@/lib/http-status';
import { createReportRepository } from '@/lib/repositories/ReportRepository';

/**
 * A Report holds text a Target supplied. It is escaped when the Report is
 * built and the document carries its own policy; these headers repeat that
 * policy and sandbox the document, so that even a mistake in escaping cannot
 * run a script on this app's origin.
 */
const REPORT_HEADERS = {
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
} as const;

const plainText = (message: string, status: number): Response =>
  new Response(message, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });

/** Serves one saved Report. The repository validates the id before it touches the file system. */
export async function GET(_request: Request, { params }: RouteContext<'/api/reports/[id]'>): Promise<Response> {
  try {
    const { id } = await params;
    const reportHtml = await createReportRepository().readHtml(id);

    return reportHtml === null
      ? plainText('There is no such Report.', HTTP_STATUS.notFound)
      : new Response(reportHtml, { status: HTTP_STATUS.ok, headers: REPORT_HEADERS });
  } catch {
    return plainText('The Report could not be read.', HTTP_STATUS.internalServerError);
  }
}
