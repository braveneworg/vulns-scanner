/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { useQueryClient } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';

import { QueryProvider } from './query-provider';

const ClientProbe = () => {
  const queryClient = useQueryClient();

  return <p>{queryClient.isFetching()} queries fetching</p>;
};

describe('QueryProvider', () => {
  it('gives its children a query client', () => {
    render(
      <QueryProvider>
        <ClientProbe />
      </QueryProvider>
    );

    expect(screen.getByText('0 queries fetching')).toBeInTheDocument();
  });
});
