# The pre-commit hook's changed-file tests do not run the pinned file list

**Date:** 2026-11-27
**Category:** testing

## What happened

A commit added `src/lib/scanner/browser/page-source.ts` with its spec. The
specs around it were run by hand, the type check and lint passed, and the
pre-commit hook reported `✅ changed-file tests passed`. The commit was made.

The full suite was red from that commit on. It was run one commit later, by
which time a second new module was on disk as well:

```
FAIL  vitest.config.spec.ts > the measured source set > is exactly the first-party modules with specs
AssertionError: expected [ …(59) ] to deeply equal [ …(57) ]
+   "src/lib/scanner/browser/page-source.ts",
+   "src/lib/scanner/checks/code-patterns.ts",
```

`vitest.config.spec.ts` pins the list of measured source files on purpose, so
that adding a module is a visible edit. Nothing imports it from `src/`, so
`vitest --changed` has no reason to run it when a file under `src/` changes.
That is why the hook stayed green.

## Why

`AGENTS.md` says all four gate commands must pass before committing. What was
run instead was the part of the gate nearest the change, on the reasoning that
the hook would catch the rest. The hook runs changed-file tests. That is a
quick check on the way in, not the gate.

## The rule

- Before every commit, run the whole gate, each command on its own line and
  judged by its own exit code:
  `pnpm run typecheck`, `pnpm run test:run`, `pnpm run lint`, `pnpm run format`.
  A subset is for the inner loop while writing, never for the commit.
- A new module under `src/` needs a line in `vitest.config.spec.ts` in the same
  commit. Add it when the file is created.
- A spec that reads the working tree, as that one does, judges what is on
  disk, not what is staged. To repair an earlier commit, set later work aside
  first, or the spec fails on files the commit does not contain.
