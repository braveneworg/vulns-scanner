/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Observation } from './Observation';

/** What came of asking the browser for one page. */
export type PageLoad = { kind: 'loaded'; observation: Observation } | { kind: 'unreachable'; reason: string };
