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
