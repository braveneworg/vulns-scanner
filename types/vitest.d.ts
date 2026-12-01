/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

// Explicit ambient test types.
//
// Without this file the jest-dom matchers (`toBeInTheDocument`, `toHaveClass`,
// …) still resolve, but only as a side effect of the dynamic
// `import('@testing-library/jest-dom/vitest')` nested inside the
// `if (typeof window !== 'undefined')` block in `setupTests.ts` — jest-dom is
// not in tsconfig.json's `types` array. That is a fragile path to depend on:
// restructure that conditional, split the setup file per Vitest project, or
// narrow `types`, and every matcher silently degrades to `any`. Misspelled or
// removed matchers would then stop being type errors while the suite keeps
// passing.
//
// Declaring the references here anchors the matcher types to the compile
// itself. tsconfig.json picks this file up via its `**/*.ts` include.

/// <reference types="vitest/globals" />
/// <reference types="@testing-library/jest-dom/vitest" />
