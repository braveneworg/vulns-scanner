/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { render, screen, within } from '@testing-library/react';

import type { ReportSummary } from '@/lib/repositories/ReportRepository';

import { ReportList } from './report-list';

vi.mock('@/lib/actions/recheck-report', () => ({ recheckReport: vi.fn() }));

const buildSummary = (overrides: Partial<ReportSummary> = {}): ReportSummary => ({
  id: '20261114T100000123Z-www.example.com',
  enteredAddress: 'example.com',
  target: 'https://www.example.com',
  outcome: 'Complete',
  startedAt: '2026-11-14T10:00:00.123Z',
  findingCount: 3,
  ...overrides,
});

describe('ReportList', () => {
  it('says there are no Reports yet when the list is empty', () => {
    render(<ReportList reports={[]} />);

    expect(screen.getByText('No Reports yet')).toBeInTheDocument();
  });

  it('links each Report to its saved document', () => {
    render(<ReportList reports={[buildSummary()]} />);

    expect(screen.getByRole('link', { name: /https:\/\/www\.example\.com/ })).toHaveAttribute(
      'href',
      '/api/reports/20261114T100000123Z-www.example.com'
    );
  });

  it('shows when the scan ran', () => {
    render(<ReportList reports={[buildSummary()]} />);

    expect(screen.getByRole('listitem')).toHaveTextContent('2026-11-14 10:00 UTC');
  });

  it('shows the number of Findings for a Complete scan', () => {
    render(<ReportList reports={[buildSummary()]} />);

    expect(screen.getByRole('listitem')).toHaveTextContent('3 Findings');
  });

  it('uses the singular for one Finding', () => {
    render(<ReportList reports={[buildSummary({ findingCount: 1 })]} />);

    expect(screen.getByRole('listitem')).toHaveTextContent(/1 Finding(?!s)/);
  });

  it('names an Unreachable scan by its Entered Address', () => {
    render(<ReportList reports={[buildSummary({ target: null, outcome: 'Unreachable', findingCount: 0 })]} />);

    expect(screen.getByRole('link', { name: /example\.com/ })).toBeInTheDocument();
  });

  it.each(['Blocked', 'Unreachable'] as const)(
    'shows the Outcome of a %s scan instead of a count of Findings',
    (outcome) => {
      render(<ReportList reports={[buildSummary({ outcome, findingCount: 0 })]} />);

      const item = within(screen.getByRole('listitem'));

      expect([item.getByText(outcome).textContent, item.queryByText(/Finding/)]).toEqual([outcome, null]);
    }
  );

  it('flags a Cut Short scan beside its count', () => {
    render(<ReportList reports={[buildSummary({ outcome: 'Cut Short' })]} />);

    expect(screen.getByRole('listitem')).toHaveTextContent(/3 Findings.*Cut Short/);
  });

  it('offers to re-check a Report’s Advisories', () => {
    render(<ReportList reports={[buildSummary()]} />);

    expect(screen.getByRole('button', { name: 'Re-check Advisories for https://www.example.com' })).toBeInTheDocument();
  });

  it('does not offer a re-check for an Unreachable scan, which detected nothing to look up', () => {
    render(<ReportList reports={[buildSummary({ target: null, outcome: 'Unreachable', findingCount: 0 })]} />);

    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('keeps the order it was given', () => {
    render(
      <ReportList
        reports={[
          buildSummary({ id: '20261114T100000123Z-b.example', target: 'https://b.example' }),
          buildSummary({ id: '20261113T100000123Z-a.example', target: 'https://a.example' }),
        ]}
      />
    );

    expect(screen.getAllByRole('link').map(({ textContent }) => textContent)).toEqual([
      expect.stringContaining('b.example'),
      expect.stringContaining('a.example'),
    ]);
  });
});
