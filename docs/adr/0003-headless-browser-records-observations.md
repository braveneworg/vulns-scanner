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

A second thing changed after the first real scans: a scan has two browsing
contexts, not one. Every page loads in a context that validates certificates,
so cookies carry from page to page as they would for a visitor. When a
certificate fails, the scan continues past it and reports it, and Chromium can
only be told to accept certificates for a whole context, never for one origin.
The first version replaced the scan's context with an accepting one, which
switched validation off for every origin until the scan ended. Now a second,
accepting context is opened on the first failure and used only for pages of
the origins whose certificate failed; cookies are copied across so they still
follow the visitor. The origin is read from the navigation request the browser
reports as failed, because the error it throws names the address that was
asked for, not the one a redirect led to. What remains: inside a page of a
distrusted origin, a script from a third origin with a bad certificate loads
where a visitor's browser would have blocked it.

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
