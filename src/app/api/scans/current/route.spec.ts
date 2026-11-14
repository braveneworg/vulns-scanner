import { beginScan, endScan } from '@/lib/services/ActiveScanService';

import { DELETE, GET } from './route';

describe('/api/scans/current', () => {
  afterEach(() => {
    endScan();
  });

  describe('GET', () => {
    it('answers with no scan when none is running', async () => {
      const response = GET();

      await expect(response.json()).resolves.toEqual({ scan: null });
    });

    it('describes the running scan and its progress', async () => {
      beginScan('example.com')?.reportProgress({ scannedPages: 4, pageBudget: 25 });

      await expect(GET().json()).resolves.toEqual({
        scan: { enteredAddress: 'example.com', scannedPages: 4, pageBudget: 25 },
      });
    });

    it('is never cached', () => {
      expect(GET().headers.get('Cache-Control')).toBe('no-store');
    });
  });

  describe('DELETE', () => {
    it('cancels the running scan and answers 204', () => {
      const scan = beginScan('example.com');
      const response = DELETE();

      expect([response.status, scan?.signal.aborted]).toEqual([204, true]);
    });

    it('answers 404 when there is no scan to cancel', () => {
      expect(DELETE().status).toBe(404);
    });
  });
});
