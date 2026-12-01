/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { renderHook } from '@testing-library/react';
import type { ReactNode } from 'react';

import { useCancelScanMutation } from './useCancelScanMutation';

const fetchMock = vi.fn<typeof fetch>();

const wrapper = ({ children }: { children: ReactNode }) => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });

  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
};

describe('useCancelScanMutation', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('asks the status route to cancel the running scan', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
    const { result } = renderHook(() => useCancelScanMutation(), { wrapper });

    await result.current.mutateAsync();

    expect(fetchMock).toHaveBeenCalledExactlyOnceWith('/api/scans/current', { method: 'DELETE' });
  });

  it('treats a scan that already ended as cancelled', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 404 }));
    const { result } = renderHook(() => useCancelScanMutation(), { wrapper });

    await expect(result.current.mutateAsync()).resolves.toBeUndefined();
  });

  it('fails when the route answers with another error', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 500 }));
    const { result } = renderHook(() => useCancelScanMutation(), { wrapper });

    await expect(result.current.mutateAsync()).rejects.toThrow('The scan could not be cancelled.');
  });
});
