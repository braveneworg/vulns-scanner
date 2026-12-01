/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import { recheckReport, type RecheckReportResult } from '@/lib/actions/recheck-report';

import { RecheckButton } from './recheck-button';

vi.mock('@/lib/actions/recheck-report', () => ({ recheckReport: vi.fn() }));

const REPORT_ID = '20261114T100000123Z-example.com';
const rechecked: RecheckReportResult = {
  success: true,
  data: { advisoriesAsOf: '2027-03-01T00:00:00Z' },
};

const press = async () => {
  render(<RecheckButton reportId={REPORT_ID} reportName="https://example.com" />);
  await userEvent.click(screen.getByRole('button'));
};

describe('RecheckButton', () => {
  it('names the Report it acts on, for people who cannot see which row it is in', () => {
    render(<RecheckButton reportId={REPORT_ID} reportName="https://example.com" />);

    expect(screen.getByRole('button', { name: 'Re-check Advisories for https://example.com' })).toBeEnabled();
  });

  it('re-checks that Report', async () => {
    vi.mocked(recheckReport).mockResolvedValue(rechecked);

    await press();

    expect(recheckReport).toHaveBeenCalledExactlyOnceWith({ reportId: REPORT_ID });
  });

  it('says how current the Advisory data it used was', async () => {
    vi.mocked(recheckReport).mockResolvedValue(rechecked);

    await press();

    expect(await screen.findByRole('status')).toHaveTextContent('Re-checked against Advisories as of 2027-03-01.');
  });

  it('is disabled while the re-check runs', async () => {
    const pending = Promise.withResolvers<RecheckReportResult>();

    vi.mocked(recheckReport).mockReturnValue(pending.promise);
    await press();

    expect(screen.getByRole('button')).toBeDisabled();

    pending.resolve(rechecked);
  });

  it('shows the reason when the re-check fails', async () => {
    vi.mocked(recheckReport).mockResolvedValue({ success: false, error: 'That Report could not be read.' });

    await press();

    expect(await screen.findByRole('alert')).toHaveTextContent('That Report could not be read.');
  });

  it('shows a plain error when the request itself fails', async () => {
    vi.mocked(recheckReport).mockRejectedValue(new Error('fetch failed'));

    await press();

    expect(await screen.findByRole('alert')).toHaveTextContent('The Report could not be re-checked. Try again.');
  });
});
