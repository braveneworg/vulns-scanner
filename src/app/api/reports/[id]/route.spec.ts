/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { GET } from './route';

const { readHtml } = vi.hoisted(() => ({ readHtml: vi.fn() }));

vi.mock('@/lib/repositories/ReportRepository', () => ({ createReportRepository: () => ({ readHtml }) }));

const REPORT_ID = '20261114T100000123Z-example.com';

const request = (id: string): Promise<Response> =>
  GET(new Request(`http://localhost:3000/api/reports/${id}`), { params: Promise.resolve({ id }) });

describe('GET /api/reports/[id]', () => {
  describe('for a saved Report', () => {
    beforeEach(() => {
      readHtml.mockResolvedValue('<!doctype html><p>Report</p>');
    });

    it('returns the Report', async () => {
      const response = await request(REPORT_ID);

      await expect(response.text()).resolves.toBe('<!doctype html><p>Report</p>');
    });

    it('looks the Report up by the id in the address', async () => {
      await request(REPORT_ID);

      expect(readHtml).toHaveBeenCalledExactlyOnceWith(REPORT_ID);
    });

    it('answers 200 as HTML', async () => {
      const response = await request(REPORT_ID);

      expect([response.status, response.headers.get('Content-Type')]).toEqual([200, 'text/html; charset=utf-8']);
    });

    // The Report holds text a Target supplied. It is escaped when the Report is
    // built; these headers make sure that even a mistake there cannot run a
    // script on this app's origin.
    it('forbids scripts and network loads, and sandboxes the document', async () => {
      const response = await request(REPORT_ID);

      expect(response.headers.get('Content-Security-Policy')).toBe(
        "default-src 'none'; style-src 'unsafe-inline'; sandbox"
      );
    });

    it('stops the browser guessing a different content type', async () => {
      const response = await request(REPORT_ID);

      expect(response.headers.get('X-Content-Type-Options')).toBe('nosniff');
    });

    it('is never cached', async () => {
      const response = await request(REPORT_ID);

      expect(response.headers.get('Cache-Control')).toBe('no-store');
    });
  });

  it('answers 404 when there is no such Report', async () => {
    readHtml.mockResolvedValue(null);

    const response = await request('20200101T000000000Z-nothing.example');

    expect(response.status).toBe(404);
  });

  it('answers 500 without internal detail when the Report cannot be read', async () => {
    readHtml.mockRejectedValue(new Error('EACCES: /Users/someone/reports'));

    const response = await request(REPORT_ID);

    expect([response.status, await response.text()]).toEqual([500, 'The Report could not be read.']);
  });
});
