# Mocked browser specs prove the wiring, not the browser

**Date:** 2026-11-14
**Category:** testing

## What happened

`src/lib/scanner/browser/browser-session.spec.ts` mocks `playwright-core`, so
it passed before the module had ever launched a browser. The first real scans
showed things no mock could:

- Chromium reports a navigation that turns into a file download as
  `page.goto: Download is starting`, with no `net::ERR_…` code. The Report said
  only "The page could not be loaded."
- The public hosts picked to exercise the HTTP fallback were useless as
  fixtures. `http-only.badssl.com` served an untrusted certificate even for
  `http://`, and `neverssl.com` timed out on one run and answered over HTTPS
  on the next. A 61-second scan looked like a hang and was only a flaky host.

The real crawl of a 31-page local site found one more: the scan stopped at the
Page Budget before reaching two links `robots.txt` disallowed, recorded "0
pages off limits", and the Report would have said robots put nothing off
limits. Every spec passed, because no spec had combined Cut Short with
disallowed links. Read the saved `reports/*.json` after a real run and ask of
each number whether the sentence the Report builds from it is true.

Two smaller slips in the same session, both caught by the gate rather than by
discipline: an `oxlint-disable` comment was written into `ScanService.ts`
(forbidden by `src/AGENTS.md`; the rule it silenced was not even enabled), and
two specs were written together with their implementation, so they were never
seen failing.

## The rule

- After changing anything under `src/lib/scanner/browser/`, run a real scan
  through the app (`pnpm run dev`, then the form) before calling it done. The
  mocked spec covers branches; it cannot tell you what Chromium does.
- Use a local server as the fixture, never a public test host:
  `python3 -m http.server <port> --bind 127.0.0.1` gives a plain-HTTP Target
  that exercises the HTTPS-then-HTTP fallback deterministically.
- A scheme that fails can take the full 30-second navigation timeout, and the
  fallback doubles it. Check the saved `reports/*.json` before diagnosing a
  hang.
- A one-off script cannot import the scanner's server modules: `server-only`
  is an alias Next provides, not an installed package, so `tsx` fails to
  resolve it. Drive the app instead, or import `playwright-core` directly.
- Run the spec and watch it fail before writing the implementation, every
  time. Never write a lint suppression "to remove later".
