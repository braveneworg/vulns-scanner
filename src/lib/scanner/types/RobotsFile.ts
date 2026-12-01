/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * What came back when the scan asked for the Target's robots.txt. `missing`
 * means the Target has none and asks nothing; `unavailable` means it could not
 * be read, so the scan cannot know what the Target asks.
 */
export type RobotsFile = { status: 'found'; text: string } | { status: 'missing' } | { status: 'unavailable' };
