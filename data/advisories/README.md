# Advisory data

Local copies of the published data the scanner matches Detected Components
against (ADR 0004). Every Report states the date of the copy it used.

## `retire-js-repository.json`

The Retire.js repository: detection signatures and vulnerable version ranges
for front-end libraries. It is an unmodified copy of `jsrepository-v3.json`
from <https://github.com/RetireJS/retire.js>, © the Retire.js contributors,
licensed under Apache-2.0 — see `RETIRE-JS-LICENSE.txt`.
`retire-js-repository.meta.json` records the commit and date it was taken from.

The file is third-party data, not project code: it is excluded from Prettier,
and it is validated with Zod when loaded
(`src/lib/validation/retire-repository.ts`). Do not edit it by hand.

### Refreshing it

```bash
gh api repos/RetireJS/retire.js/contents/repository/jsrepository-v3.json \
  -H "Accept: application/vnd.github.raw" > data/advisories/retire-js-repository.json
gh api "repos/RetireJS/retire.js/commits?path=repository/jsrepository-v3.json&per_page=1" \
  --jq '.[0] | {commit: .sha, asOf: .commit.committer.date}'
```

Then update `commit`, `asOf` and `fetchedAt` in the meta file and run the
gate: the repository spec fails if the new copy no longer matches the schema.

Last, read the new copy's `backdoored` list. The scanner does not load it
(ADR 0004): the domains are kept as `COMPROMISED_SOURCES` in
`src/lib/scanner/checks/content-checks.ts`, so a domain that is new in the
list has to be added there by hand.
