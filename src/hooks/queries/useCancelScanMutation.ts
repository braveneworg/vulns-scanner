import { useMutation, type UseMutationResult } from '@tanstack/react-query';

const NOT_FOUND = 404;

const cancelScan = async (): Promise<void> => {
  const response = await fetch('/api/scans/current', { method: 'DELETE' });

  // 404 means the scan ended on its own before the request arrived, which is what was wanted.
  if (!response.ok && response.status !== NOT_FOUND) {
    throw new Error('The scan could not be cancelled.');
  }
};

/**
 * Cancels the running scan. It calls a route rather than a Server Action
 * because Server Actions from one client run one after another, so a cancel
 * action would wait behind the scan it is meant to stop.
 */
export const useCancelScanMutation = (): UseMutationResult<void, Error, void> =>
  useMutation({ mutationFn: cancelScan });
