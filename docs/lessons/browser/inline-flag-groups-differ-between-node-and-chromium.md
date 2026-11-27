# An inline `(?i:…)` group meant one thing in Node and another in Chromium

**Date:** 2026-11-27
**Category:** browser

## What happened

A pattern the scan hands to the browser needed part of itself to ignore letter
case, and was written with an inline flag group:

```
Storage(?:\.|\[)(?i:(?:access|refresh|id|auth|session|bearer)[_.-]?token|jwt|token)\s*=
```

Against `Storage.accessToken =` it did not match in the Node the specs run on
(24.21, V8 13.6) and did match in the Chromium the scan uses (159). Shorter
variants matched in both: two alternatives instead of six, or `\.` instead of
`(?:\.|\[)` in front. The same pattern with the ordinary `i` flag matched in
both.

It was caught only because the spec had one sample in camel case. Without
that sample the spec would have been green, and with a bug the other way round
the scan would have been wrong while the spec was right.

## Why it matters here

Patterns are written and tested in one JavaScript engine and run in another.
The specs compile them in Node; a scan compiles them inside headless Chromium
(ADR 0003). Anything the two versions of V8 treat differently makes the specs
describe a different scanner from the one that runs.

## The rule

- Do not use inline flag groups (`(?i:…)`, `(?s:…)`) in a pattern handed to
  the browser. A `CodePattern` that must ignore case sets `ignoreCase`, which
  becomes the plain `i` flag. `code-patterns.spec.ts` fails if a source
  contains `(?i`.
- Prefer syntax that has been in V8 for years in these patterns. Lookbehind
  and backreferences are fine; anything from the last two ECMAScript editions
  needs a run in both engines before it is trusted.
- After changing a pattern, run it in the scan's own browser as well as in the
  spec. A ten-line script that launches `playwright-core` and evaluates the
  pattern in a blank page is enough, and is also where its speed on a few
  megabytes should be measured.
- Give every case-insensitive pattern at least one sample in lower case, one
  in camel case and one in capitals.
