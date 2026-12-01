/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * Unsafe code found in the code a Target served, reported by the kind of the
 * pattern that recognised it. The code is the Target's own text and untrusted.
 */
export interface CodeSighting {
  kind: string;
  /** The code that matched, on one line and cut off at a fixed length. */
  excerpt: string;
  /** The script file it was in, or null when it was in the page's own HTML: an inline script or an attribute. */
  scriptAddress: string | null;
}
