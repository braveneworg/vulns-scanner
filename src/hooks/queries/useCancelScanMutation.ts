/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { useMutation, type UseMutationResult } from '@tanstack/react-query';

import { HTTP_STATUS } from '@/lib/http-status';

const cancelScan = async (): Promise<void> => {
  const response = await fetch('/api/scans/current', { method: 'DELETE' });

  // 404 means the scan ended on its own before the request arrived, which is what was wanted.
  if (!response.ok && response.status !== HTTP_STATUS.notFound) {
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
