# Scans are passive only

The scanner accepts any web address, including sites the user does not own, so
it must never do anything an ordinary visitor's browser would not do. We decided
every scan is a Passive Scan: no injection payloads, no parameter fuzzing, no
guessed paths. Active probing of a third-party site is unauthorized access in
most jurisdictions, and restricting the tool to owned sites was rejected because
scanning any site is the point of the product.

## Consequences

- High-value findings that need a guessed request — an exposed `/.env` or
  `/.git/`, an admin panel, a reflected-XSS confirmation — are out of scope by
  design. Do not add them as Checks.
- Following links automatically is the one thing a scan does that a visitor
  does not, so link-following obeys `robots.txt`. Reading `robots.txt` is the
  single permitted request to a path nothing linked to. The entry page is always
  scanned because the user asked for it directly.
- One more request is made that no page linked to: the Target's front page
  over plain HTTP, once, without following redirects, to see whether a visitor
  who types the address without `https://` is sent on to HTTPS. That is the
  request such a visitor's browser makes, so it stays within a Passive Scan.
- Looking for secrets and source maps is done by reading script files the
  page already loaded, and for secrets also the page's own HTML: its inline
  scripts, comments and attributes. Neither sends a request. A source map a
  script points to is never requested: a visitor's browser does not fetch it,
  so the Finding says the pointer was seen, not that the map was read.
- The scan never disguises itself or works around bot protection. A Target that
  challenges, refuses, or rate-limits the scan gets a Blocked Outcome, not a
  retry. Do not add stealth tooling to "improve coverage".
- Software a Target runs but never reveals cannot be detected, so every report
  must state what the scan could not see. A report with no Findings does not
  mean the Target is safe.
