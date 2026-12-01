/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { render, screen } from '@testing-library/react';

import Home from './page';

const { list } = vi.hoisted(() => ({ list: vi.fn() }));

vi.mock('@/lib/repositories/ReportRepository', () => ({ createReportRepository: () => ({ list }) }));
vi.mock('@/lib/actions/start-scan', () => ({ startScan: vi.fn() }));
vi.mock('@/lib/actions/recheck-report', () => ({ recheckReport: vi.fn() }));
vi.mock('@/hooks/queries/useCurrentScanQuery', () => ({ useCurrentScanQuery: () => ({ data: null }) }));
vi.mock('@/hooks/queries/useCancelScanMutation', () => ({
  useCancelScanMutation: () => ({ mutate: vi.fn(), isPending: false }),
}));

describe('Home', () => {
  beforeEach(() => {
    list.mockResolvedValue([
      {
        id: '20261114T100000123Z-www.example.com',
        enteredAddress: 'example.com',
        target: 'https://www.example.com',
        outcome: 'Complete',
        startedAt: '2026-11-14T10:00:00.123Z',
        findingCount: 3,
      },
    ]);
  });

  it('names the tool', async () => {
    render(await Home());

    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Site vulnerability scanner');
  });

  it('says that scans are passive', async () => {
    render(await Home());

    expect(screen.getByText(/only requests what an ordinary visitor’s browser would/)).toBeInTheDocument();
  });

  it('offers the scan form', async () => {
    render(await Home());

    expect(screen.getByRole('button', { name: 'Scan' })).toBeInTheDocument();
  });

  it('lists past Reports', async () => {
    render(await Home());

    expect(screen.getByRole('link', { name: /https:\/\/www\.example\.com/ })).toBeInTheDocument();
  });

  it('still offers the scan form when past Reports cannot be read', async () => {
    list.mockRejectedValue(new Error('EACCES'));

    render(await Home());

    expect(screen.getByRole('alert')).toHaveTextContent('Past Reports could not be read.');
  });
});
