# `git commit -m` paragraphs are not wrapped, and commitlint rejects them

**Date:** 2026-11-14
**Category:** git-workflow

## What happened

A commit was made with several `-m` flags, one paragraph each. Every hook
passed until `commit-msg`, where commitlint refused it:

```
✖   body's lines must not be longer than 72 characters [body-max-line-length]
```

`-m` writes each value as one line, however long. Nothing was lost — the index
was still staged — but the pre-commit gate had to run a second time.

## The rule

Write any commit message that has a body to a file, wrapped at 72 characters,
and commit with `git commit -F <file>`. Keep `-m` for one-line messages.

## Committing part of a file

The same commit needed only some of the changes in `package.json` and
`pnpm-lock.yaml`. Interactive staging is not available to an agent, and a
lockfile cannot be split by hunks anyway. What worked:

1. Copy both files somewhere safe first. lint-staged hides the unstaged half
   of a partially staged file and may not restore it on failure (see
   `tooling/lint-staged-discards-unstaged-edits-on-failure.md`).
2. Build the wanted `package.json` in a scratch folder and generate its
   lockfile there with `pnpm install --lockfile-only`.
3. Stage those exact contents without touching the working tree:
   `git hash-object -w <file>`, then
   `git update-index --cacheinfo 100644,<sha>,<path>`.
4. Read `git diff --cached` before committing.
