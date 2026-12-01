/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * What the Target does with a plain-HTTP request for its front page. Recorded
 * on the entry page only; every other Observation says `not-checked`.
 */
export type PlainHttpBehaviour = 'redirects-to-https' | 'served-over-http' | 'unknown' | 'not-checked';
