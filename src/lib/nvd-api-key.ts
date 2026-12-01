/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

/**
 * An NVD API key is optional: it only raises the rate limit, and a lookup must
 * work without one. When set it is a secret, so it lives in the environment
 * and is read only here.
 */
export const nvdApiKey = (): string | undefined => {
  const key = process.env.NVD_API_KEY?.trim();

  return key === undefined || key === '' ? undefined : key;
};
