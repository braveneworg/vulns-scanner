/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { UseQueryOptions } from '@tanstack/react-query';

/**
 * What a call site may tune on a query hook (`enabled`, `refetchInterval`,
 * `staleTime`, …). The key and the fetcher stay locked inside the hook.
 */
export type QueryOptionsOverride<TData> = Omit<UseQueryOptions<TData>, 'queryKey' | 'queryFn'>;
