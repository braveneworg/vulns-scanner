/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { useQuery, type UseQueryResult } from '@tanstack/react-query';

import type { QueryOptionsOverride } from '@/hooks/query-options';
import { queryKeys } from '@/lib/query-keys';
import { type CurrentScan, currentScanResponseSchema } from '@/lib/validation/active-scan';

const POLL_INTERVAL_MS = 1000;

const fetchCurrentScan = async (signal: AbortSignal): Promise<CurrentScan> => {
  // Progress changes every second and must never be served from a cache.
  const response = await fetch('/api/scans/current', { cache: 'no-store', signal });

  if (!response.ok) {
    throw new Error('The scan’s progress could not be read.');
  }

  return currentScanResponseSchema.parse(await response.json()).scan;
};

/**
 * The scan that is running now and how many pages it has scanned, polled once
 * a second. `data` is null when no scan is running. Pass `enabled: false` to
 * stop polling when nothing is being scanned.
 */
export const useCurrentScanQuery = (options: QueryOptionsOverride<CurrentScan> = {}): UseQueryResult<CurrentScan> =>
  useQuery({
    refetchInterval: POLL_INTERVAL_MS,
    ...options,
    queryKey: queryKeys.scans.current,
    queryFn: ({ signal }) => fetchCurrentScan(signal),
  });
