# A headless browser records Observations; Checks never touch the browser

Scans load each page in a headless browser rather than issuing plain HTTP
requests. Most sites ship bundled, minified JavaScript and build their links at
runtime, so plain requests miss late-loaded scripts, miss links on
JavaScript-built pages, and cannot ask a running page which library versions it
loaded — the most reliable way to identify a bundled library. A real browser
also satisfies the Passive Scan definition literally. The cost is a browser
download of a few hundred MB and slower scans, accepted because the tool runs
locally (ADR 0002).

The browser's only job is to produce an Observation per Scanned Page. Checks and
component detection are functions over Observations, so they are tested with
hand-written Observations and the browser dependency stays in one module.

The browser is driven by `playwright-core` with its headless Chromium build.
It was chosen over `puppeteer-core` because it has no npm dependencies of its
own, so it adds nothing transitive to audit. Both are Apache-2.0.

One job was added to the browser after this was first written: looking inside
script files for the text patterns that identify a bundled library. That is
pattern matching, not recording, and it lives in the browser module anyway
because the browser is the only place a runaway match can be killed. The
matching runs in a blank page that is closed when it finishes or after three
seconds. The rule above still holds where it matters: the browser is handed
patterns and reports which matched, knowing nothing of libraries or
Advisories, and detection still reads only Observations.

## Considered Options

- **Matching file-content patterns in the app's process** — simplest, and fast
  on ordinary files, rejected because a hostile file freezes the single thread
  for minutes with the Cancel button dead.
- **A Node worker thread for the matching** — isolates as well, rejected
  because workers are awkward under the Next bundler and the browser was
  already there.

- **Plain HTTP requests plus HTML parsing** — lighter and simpler, rejected
  because detection of bundled libraries is the product's weakest point and this
  makes it worse.
