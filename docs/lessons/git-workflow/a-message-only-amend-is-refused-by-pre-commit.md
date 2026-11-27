# A commit message cannot be reworded with `--amend`

**Date:** 2026-11-27
**Category:** git-workflow

## What happened

A commit body said "seventeen" where the code it described had eighteen. The
commit was five back on an unpushed branch. Rewording it failed:

```
$ git commit --amend -F fixed-message.txt
🚫 No staged changes to commit.
   Stage your changes before committing.
husky - pre-commit script failed (code 1)
```

The pre-commit hook refuses a commit with nothing staged, and an amend that
changes only the message stages nothing. `--no-verify` is not allowed, and
building the commit with `git commit-tree` would bypass the hooks just the
same.

## What works

Re-make the commit from its own content, so the hooks run on a real staged
change, then replay what came after it:

```bash
git branch backup/before-reword                   # keep the old tip findable
git checkout --detach <parent-of-the-commit>
git checkout <the-commit> -- .                    # stage exactly what it changed
git commit -F fixed-message.txt                   # hooks run
git rebase --onto HEAD <the-commit> <branch>      # replay the later commits
git diff --quiet backup/before-reword HEAD && git branch -D backup/before-reword
```

The last line is the check that matters: the tree at the end must be identical
to the tree before. If the commit deleted files, remove them by hand before
committing, because `git checkout <commit> -- .` only adds and changes.

## The rule

- Count before writing a number into a commit message. `grep -c` is quicker
  than this procedure.
- Only for commits that have not been pushed.
