/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/** Recognisable text of a library found inside a script file, reported by the pattern that found it. */
export interface ContentMatch {
  pattern: string;
  version: string;
  scriptAddress: string;
}
