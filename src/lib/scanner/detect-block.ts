/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Observation } from '@/lib/scanner/types/Observation';

import { headerValues } from './checks/response-headers';

const TOO_MANY_REQUESTS = 429;
const SERVICE_UNAVAILABLE = 503;
const REFUSALS: readonly number[] = [401, 403];

/**
 * Says, in plain words, why a response means the Target challenged, refused or
 * rate-limited the scan — or null when it is an ordinary answer. A blocked
 * scan stops; it never retries or works around the block (ADR 0001).
 */
export const detectBlock = (observation: Observation): string | null => {
  const { statusCode } = observation;

  if (headerValues(observation, 'cf-mitigated').includes('challenge')) {
    return 'The Target answered with a bot challenge instead of the page.';
  }

  if (statusCode === TOO_MANY_REQUESTS) {
    return 'The Target asked the scan to slow down (HTTP 429).';
  }

  if (statusCode === SERVICE_UNAVAILABLE && headerValues(observation, 'retry-after').length > 0) {
    return 'The Target asked the scan to slow down (HTTP 503 with Retry-After).';
  }

  return REFUSALS.includes(statusCode) ? `The Target refused the request (HTTP ${statusCode}).` : null;
};
