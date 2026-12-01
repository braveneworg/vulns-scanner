/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { useCancelScanMutation } from '@/hooks/queries/useCancelScanMutation';
import { useCurrentScanQuery } from '@/hooks/queries/useCurrentScanQuery';
import { startScan, type StartScanResult } from '@/lib/actions/start-scan';

import { ScanForm } from './scan-form';

vi.mock('@/lib/actions/start-scan', () => ({ startScan: vi.fn() }));
vi.mock('@/hooks/queries/useCurrentScanQuery', () => ({ useCurrentScanQuery: vi.fn() }));
vi.mock('@/hooks/queries/useCancelScanMutation', () => ({ useCancelScanMutation: vi.fn() }));

const cancelScan = vi.fn();

const progressIs = (scannedPages: number | null): void => {
  const data = scannedPages === null ? null : { enteredAddress: 'example.com', scannedPages, pageBudget: 25 };

  vi.mocked(useCurrentScanQuery).mockReturnValue({ data } as ReturnType<typeof useCurrentScanQuery>);
};

const REPORT_ID = '20261114T100000123Z-example.com';
const scanned: StartScanResult = {
  success: true,
  data: { reportId: REPORT_ID },
};

const submit = async (typed: string, onReportReady = vi.fn()) => {
  const user = userEvent.setup();

  render(<ScanForm onReportReady={onReportReady} />);
  await user.type(screen.getByLabelText('Web address'), typed);
  await user.click(screen.getByRole('button', { name: 'Scan' }));

  return onReportReady;
};

describe('ScanForm', () => {
  beforeEach(() => {
    progressIs(null);
    vi.mocked(useCancelScanMutation).mockReturnValue({
      mutate: cancelScan,
      isPending: false,
    } as unknown as ReturnType<typeof useCancelScanMutation>);
  });

  it('does not poll for progress or offer Cancel while idle', () => {
    render(<ScanForm />);

    expect([vi.mocked(useCurrentScanQuery).mock.lastCall, screen.queryByRole('button', { name: 'Cancel' })]).toEqual([
      [{ enabled: false }],
      null,
    ]);
  });

  it('labels the address field and says no scheme is needed', () => {
    render(<ScanForm />);

    expect(screen.getByLabelText('Web address')).toHaveAccessibleDescription(/no need to type https:\/\//i);
  });

  it('starts a scan of the Entered Address', async () => {
    vi.mocked(startScan).mockResolvedValue(scanned);

    await submit('example.com');

    expect(startScan).toHaveBeenCalledExactlyOnceWith({ enteredAddress: 'example.com' });
  });

  it('opens the Report when the scan finishes', async () => {
    vi.mocked(startScan).mockResolvedValue(scanned);

    const onReportReady = await submit('example.com');

    expect(onReportReady).toHaveBeenCalledExactlyOnceWith(`/api/reports/${REPORT_ID}`);
  });

  it('opens the Report in this tab unless told otherwise', async () => {
    const assign = vi.spyOn(globalThis.location, 'assign').mockImplementation(() => undefined);
    const user = userEvent.setup();

    vi.mocked(startScan).mockResolvedValue(scanned);
    render(<ScanForm />);
    await user.type(screen.getByLabelText('Web address'), 'example.com');
    await user.click(screen.getByRole('button', { name: 'Scan' }));

    expect(assign).toHaveBeenCalledExactlyOnceWith(`/api/reports/${REPORT_ID}`);
  });

  describe('with an address that cannot be scanned', () => {
    it('shows the reason on the field', async () => {
      await submit('file:///etc/passwd');

      expect(screen.getByLabelText('Web address')).toHaveAccessibleErrorMessage(
        'Only http and https addresses can be scanned.'
      );
    });

    it('marks the field invalid', async () => {
      await submit('file:///etc/passwd');

      expect(screen.getByLabelText('Web address')).toBeInvalid();
    });

    it('does not start a scan', async () => {
      await submit('file:///etc/passwd');

      expect(startScan).not.toHaveBeenCalled();
    });
  });

  describe('while a scan is running', () => {
    const start = async () => {
      const pending = Promise.withResolvers<StartScanResult>();

      vi.mocked(startScan).mockReturnValue(pending.promise);
      await submit('example.com');

      return pending;
    };

    it('says so', async () => {
      const { resolve } = await start();

      expect(screen.getByRole('status')).toHaveTextContent('Scanning example.com');

      resolve(scanned);
    });

    it('polls for progress', async () => {
      const { resolve } = await start();

      expect(vi.mocked(useCurrentScanQuery).mock.lastCall).toEqual([{ enabled: true }]);

      resolve(scanned);
    });

    it('shows how many pages have been scanned against the Page Budget', async () => {
      progressIs(4);
      const { resolve } = await start();

      expect(screen.getByRole('status')).toHaveTextContent('4 of up to 25 pages scanned');

      resolve(scanned);
    });

    it('cancels the scan when Cancel is pressed', async () => {
      const { resolve } = await start();

      await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));

      expect(cancelScan).toHaveBeenCalledOnce();

      resolve(scanned);
    });

    it('disables the button so a second scan cannot be started', async () => {
      const { resolve } = await start();

      expect(screen.getByRole('button', { name: /Scanning/ })).toBeDisabled();

      resolve(scanned);
    });
  });

  describe('when the scan was cancelled', () => {
    const cancelled: StartScanResult = { success: false, reason: 'cancelled', error: 'The scan was cancelled.' };

    it('says so plainly, not as an error', async () => {
      vi.mocked(startScan).mockResolvedValue(cancelled);

      await submit('example.com');

      // Waits for the message itself: while the scan is still winding down, the status line says "Scanning…".
      const notice = await screen.findByText('The scan was cancelled.');

      expect([notice.tagName, screen.queryByRole('alert')]).toEqual(['OUTPUT', null]);
    });

    it('does not open a Report', async () => {
      vi.mocked(startScan).mockResolvedValue(cancelled);

      const onReportReady = await submit('example.com');

      expect(onReportReady).not.toHaveBeenCalled();
    });
  });

  describe('when the scan cannot be run', () => {
    it('shows the error the server gave', async () => {
      vi.mocked(startScan).mockResolvedValue({ success: false, reason: 'failed', error: 'A scan is already running.' });

      await submit('example.com');

      expect(await screen.findByRole('alert')).toHaveTextContent('A scan is already running.');
    });

    it('shows a plain error when the request itself fails', async () => {
      vi.mocked(startScan).mockRejectedValue(new Error('fetch failed'));

      await submit('example.com');

      expect(await screen.findByRole('alert')).toHaveTextContent('The scan could not be started. Try again.');
    });

    it('does not open a Report', async () => {
      vi.mocked(startScan).mockResolvedValue({ success: false, reason: 'failed', error: 'A scan is already running.' });

      const onReportReady = await submit('example.com');

      expect(onReportReady).not.toHaveBeenCalled();
    });

    it('lets the user try again', async () => {
      vi.mocked(startScan).mockResolvedValue({ success: false, reason: 'failed', error: 'A scan is already running.' });

      await submit('example.com');

      expect(await screen.findByRole('button', { name: 'Scan' })).toBeEnabled();
    });
  });
});
