/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { CodePattern } from '@/lib/scanner/types/CodePattern';
import type { SecretPattern } from '@/lib/scanner/types/SecretPattern';

/**
 * Stand-ins for what a scan looks for inside served code: one pattern of each
 * kind, and a text each recognises. The specs of the matching itself and the
 * specs that run it in a real browser are held to the same ones.
 */

/** Shaped like an AWS access key and worth nothing. Assembled at run time, so no credential-shaped text sits in a file. */
export const FAKE_KEY = ['AK', 'IA', 'Z'.repeat(16)].join('');

export const AWS_KEY: SecretPattern = { kind: 'AWS access key', source: 'AKIA[0-9A-Z]{16}' };

/** Captures the version from the banner jQuery writes at the top of its file. */
export const JQUERY_BANNER = String.raw`/\*! jQuery v([0-9][0-9.a-z_\-]+)`;

export const WRITES_ADDRESS: CodePattern = {
  kind: 'address-into-page',
  source: String.raw`document\.write\([^;]{0,80}?location\.href`,
};
