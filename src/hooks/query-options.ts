import type { UseQueryOptions } from '@tanstack/react-query';

/**
 * What a call site may tune on a query hook (`enabled`, `refetchInterval`,
 * `staleTime`, …). The key and the fetcher stay locked inside the hook.
 */
export type QueryOptionsOverride<TData> = Omit<UseQueryOptions<TData>, 'queryKey' | 'queryFn'>;
