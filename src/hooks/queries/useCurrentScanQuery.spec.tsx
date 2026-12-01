/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { renderHook, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';

import { useCurrentScanQuery } from './useCurrentScanQuery';

const fetchMock = vi.fn<typeof fetch>();

const wrapper = ({ children }: { children: ReactNode }) => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });

  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
};

const json = (body: unknown, status = 200): Response => Response.json(body, { status });

describe('useCurrentScanQuery', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('returns the running scan and its progress', async () => {
    fetchMock.mockResolvedValue(json({ scan: { enteredAddress: 'example.com', scannedPages: 4, pageBudget: 25 } }));

    const { result } = renderHook(() => useCurrentScanQuery({ refetchInterval: false }), { wrapper });

    await waitFor(() => {
      expect(result.current.data).toEqual({ enteredAddress: 'example.com', scannedPages: 4, pageBudget: 25 });
    });
  });

  it('returns null when no scan is running', async () => {
    fetchMock.mockResolvedValue(json({ scan: null }));

    const { result } = renderHook(() => useCurrentScanQuery({ refetchInterval: false }), { wrapper });

    await waitFor(() => {
      expect(result.current.data).toBeNull();
    });
  });

  it('asks the status route, uncached, and forwards the abort signal', async () => {
    fetchMock.mockResolvedValue(json({ scan: null }));

    renderHook(() => useCurrentScanQuery({ refetchInterval: false }), { wrapper });

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledExactlyOnceWith('/api/scans/current', {
        cache: 'no-store',
        signal: expect.any(AbortSignal),
      });
    });
  });

  it('does not ask at all while disabled', () => {
    renderHook(() => useCurrentScanQuery({ enabled: false }), { wrapper });

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('fails when the route answers with an error status', async () => {
    fetchMock.mockResolvedValue(json({}, 500));

    const { result } = renderHook(() => useCurrentScanQuery({ refetchInterval: false }), { wrapper });

    await waitFor(() => {
      expect(result.current.isError).toBe(true);
    });
  });

  it('fails when the answer is not the expected shape', async () => {
    fetchMock.mockResolvedValue(json({ scan: { scannedPages: 'four' } }));

    const { result } = renderHook(() => useCurrentScanQuery({ refetchInterval: false }), { wrapper });

    await waitFor(() => {
      expect(result.current.isError).toBe(true);
    });
  });
});
