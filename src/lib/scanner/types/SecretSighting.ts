/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * A secret found in the code a Target served. Only its kind and a masked
 * fragment are ever recorded: the secret itself never leaves the browser.
 */
export interface SecretSighting {
  kind: string;
  /** The first few characters, then an ellipsis. */
  masked: string;
  /** The script file it was in, or null when it was in the page's own HTML: an inline script, a comment or an attribute. */
  scriptAddress: string | null;
}
