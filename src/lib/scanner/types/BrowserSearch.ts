/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { CodePattern } from './CodePattern';
import type { SecretPattern } from './SecretPattern';

/**
 * What a scan has the browser look for in every page it loads. The browser is
 * handed expressions and patterns and reports which answered or matched; it
 * knows nothing of the Advisory data or the Checks they come from.
 */
export interface BrowserSearch {
  /** Expressions to evaluate in every page, so that software can report its own version. */
  runtimeExpressions: string[];
  /** Regular-expression sources to look for inside the script files a page loads. */
  contentPatterns: string[];
  /** Kinds of secret to look for inside those script files and the page's own HTML. */
  secretPatterns: SecretPattern[];
  /** Kinds of unsafe code to look for inside those script files and the page's own HTML. */
  codePatterns: CodePattern[];
}
