/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/** A kind of unsafe code and the regular-expression source that recognises one way of writing it. */
export interface CodePattern {
  kind: string;
  source: string;
  /** True when letter case does not matter anywhere in the pattern. Left out, it matters. */
  ignoreCase?: boolean;
}
