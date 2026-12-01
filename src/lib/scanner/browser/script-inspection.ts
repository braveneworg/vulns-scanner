/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { CodePattern } from '@/lib/scanner/types/CodePattern';
import type { CodeSighting } from '@/lib/scanner/types/CodeSighting';
import type { ContentMatch } from '@/lib/scanner/types/ContentMatch';
import type { SecretPattern } from '@/lib/scanner/types/SecretPattern';
import type { SecretSighting } from '@/lib/scanner/types/SecretSighting';

/**
 * The matching done on the text of one script file, or of a page's own HTML.
 * It is kept apart from `script-examination.ts`, which decides what is
 * matched and where, because this function is the part that runs inside the
 * browser: it is sent there as text, so it can be tested here as the plain
 * function it is.
 */

export interface ScriptPatterns {
  /** Sources that capture a library's version from recognisable text in its code. */
  contentPatterns: string[];
  secretPatterns: SecretPattern[];
  /** Kinds of unsafe code to look for, in script files and in the page's own HTML. */
  codePatterns: CodePattern[];
}

/** What looking inside one text found. */
export interface ScriptFindings {
  hits: Omit<ContentMatch, 'scriptAddress'>[];
  secrets: Omit<SecretSighting, 'scriptAddress'>[];
  code: Omit<CodeSighting, 'scriptAddress'>[];
  pointsToSourceMap: boolean;
}

/**
 * Runs inside a browser page, not in this process, so it must stand alone: no
 * imports, no outer variables. A pattern that does not compile is skipped. A
 * secret is masked here, so the secret itself never leaves the browser. Unsafe
 * code is not a secret: what matched is handed back, on one line and cut off
 * at 200 characters, so the Report can show where to look.
 */
export const inspectScript = ({
  text,
  contentPatterns,
  secretPatterns,
  codePatterns,
}: ScriptPatterns & { text: string }): ScriptFindings => {
  const firstMatch = (source: string, flags = ''): RegExpExecArray | null => {
    try {
      return new RegExp(source, flags).exec(text);
    } catch {
      return null;
    }
  };

  return {
    hits: contentPatterns.flatMap((pattern) => {
      const version = firstMatch(pattern)?.[1];

      return version === undefined ? [] : [{ pattern, version: version.slice(0, 64) }];
    }),
    secrets: secretPatterns.flatMap(({ kind, source }) => {
      const secret = firstMatch(source)?.[0];

      return secret === undefined ? [] : [{ kind, masked: `${secret.slice(0, 4)}…` }];
    }),
    code: codePatterns.flatMap(({ kind, source, ignoreCase = false }) => {
      const code = firstMatch(source, ignoreCase ? 'i' : '')?.[0];

      return code === undefined ? [] : [{ kind, excerpt: code.replaceAll(/\s+/g, ' ').slice(0, 200) }];
    }),
    // Only a comment at the very end of the file is the pointer build tools write.
    pointsToSourceMap: /\/\/[#@] sourceMappingURL=\S+\s*$/.test(text.slice(-2000)),
  };
};
