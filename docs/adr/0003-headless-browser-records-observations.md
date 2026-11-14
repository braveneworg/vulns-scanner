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

## Considered Options

- **Plain HTTP requests plus HTML parsing** — lighter and simpler, rejected
  because detection of bundled libraries is the product's weakest point and this
  makes it worse.
