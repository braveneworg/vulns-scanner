/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { RobotsFile } from './RobotsFile';

/** `not-read` is for a scan that stopped before it reached the point of following links. */
export type RobotsFileStatus = RobotsFile['status'] | 'not-read';
