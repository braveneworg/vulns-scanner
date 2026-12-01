/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { nvdApiKey } from './nvd-api-key';

vi.mock('server-only', () => ({}));

describe('nvdApiKey', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('is the key set in the environment, without surrounding space', () => {
    vi.stubEnv('NVD_API_KEY', '  placeholder-key \n');

    expect(nvdApiKey()).toBe('placeholder-key');
  });

  it.each([
    ['not set', undefined],
    ['empty', ''],
    ['only space', '   '],
  ])('is undefined when the variable is %s, so the lookup goes without one', (_case, value) => {
    vi.stubEnv('NVD_API_KEY', value);

    expect(nvdApiKey()).toBeUndefined();
  });
});
