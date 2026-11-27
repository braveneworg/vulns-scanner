# One patch for the spec and the code skips the red step

**Date:** 2026-11-15
**Category:** testing

## What happened

While fixing the review findings on the scanner branch, edits were applied
with small patch scripts, several files at a time. Twice the script that
changed the spec and the script that changed the code were run back to back
with no test run between them:

- `src/lib/http-status.ts` and its spec were written in the same step.
- The Report's glossary wording and re-check statement: the spec patch and the
  implementation patch ran one after the other, and the first test run came
  after both.

Both ended green, and nothing was found wrong afterwards. But a spec that has
never been seen failing has not shown that it can fail. Another batch in the
same session showed what that hides: four of the new certificate specs passed
before any code was written, because the old code already did what they
assert. That was only visible because that batch was run red first.

The rule was already written down
(`mocked-browser-specs-need-a-real-run.md`: "Run the spec and watch it fail
before writing the implementation, every time"). It was broken anyway, because
batching edits made the two steps feel like one.

## The rule

- A patch touches specs or code, never both. Run the affected specs after the
  spec patch and read which ones fail before writing the code patch.
- A new spec that passes before the code exists is a finding. Either it
  duplicates an existing spec, or it asserts something the old code already
  did. Decide which, and say so, before moving on.
- This holds for pure refactors of constants and helpers too. A one-line
  module is where the step gets skipped.

## Again, 2026-11-27

The spec for `page-source.ts` was written first and seen failing, because
the module did not exist. Then two of its cases were reworded to state the
length limit more simply, and the module was written, in one command. Those
two cases were never seen failing for their own reason.

"The file is already red" hid it: a spec that fails because its import does
not resolve says nothing about any single case in it. Each case was checked
afterwards by breaking the code on purpose and watching it fail, which is the
remedy when the step has been skipped.

- A spec that is red because the module is missing is not yet red. After the
  first version of the code exists, a changed case needs its own failing run.
- A case that only says what must not happen passes before the code exists.
  Break the code the way the case forbids and watch it fail before trusting
  it.
