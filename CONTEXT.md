# Site Vulnerability Scanner

Examines a public website from the outside and reports the security weaknesses
that can be observed without attacking it.

## Language

**Target**:
The single origin a scan examines: the one reached by following redirects from
the web address the user entered. Each subdomain is a separate Target.
_Avoid_: Site, URL, host, domain

**Entered Address**:
What the user typed to start a scan, with or without a scheme or path. It leads
to a Target but is not one: redirects can land on a different origin.
_Avoid_: URL, input, domain

**Scanned Page**:
A page of the Target that a scan actually examined, reached from the entry page
by following links within the Target.
_Avoid_: URL, route, document

**Observation**:
The record of everything a scan saw while loading one Scanned Page. Checks and
component detection examine Observations, never the live Target.
_Avoid_: Snapshot, capture, crawl result, page data

**Served Code**:
The code a Target sends to every visitor's browser: the script files a Scanned
Page loaded and the page's own HTML, meaning its inline scripts, comments and
attributes but not the text a visitor reads. A scan reads Served Code. It never
runs it, and cannot follow a value from one statement to the next.
_Avoid_: Source, client-side code, front end

**Page Budget**:
The maximum number of Scanned Pages in one scan. A scan that stops at the
budget with links still unvisited is cut short, and says so.
_Avoid_: Crawl limit, depth, max pages

**Passive Scan**:
An examination of a Target that only requests what an ordinary visitor's
browser would request and draws conclusions from the responses. It never sends
injection payloads, fuzzes parameters, or guesses paths, and it stays out of
pages the Target asks crawlers to avoid.
_Avoid_: Pen test, attack, probe, audit

**Detected Component**:
Third-party software, at a particular version, that a Passive Scan identified
from the Target's responses in one of two ways: from the code the Target
served, or from a version the Target reported about itself. Which of the two it
was sets the Confidence of its Finding. Software the Target runs but never
reveals is not a Detected Component.
_Avoid_: Package, dependency, library, server software (as a separate kind)

**Advisory**:
A published record that specific versions of a piece of software contain a
known vulnerability.
_Avoid_: CVE, vulnerability record

**Re-check**:
Matching the Detected Components of a saved scan against Advisories again,
without visiting the Target. It can find Advisories published since the scan.
It cannot find a component the scan did not identify.
_Avoid_: Rescan, refresh, update

**Check**:
A single named rule from the scanner's fixed catalogue that examines a Target's
responses for one specific insecure configuration or practice.
_Avoid_: Test, rule, pattern, heuristic

**Weakness**:
An insecure configuration or practice that a Check observed in the Target's
responses. It concerns how the Target is set up or written, not which software
version it runs.
_Avoid_: Vulnerable pattern, misconfiguration, issue

**Finding**:
One item a scan reports: either a Detected Component together with every
Advisory that matches it, or a Weakness.
_Avoid_: Vulnerability, issue, result, alert

**Outcome**:
How a scan ended: _Complete_, _Cut Short_ (the Page Budget ran out), _Blocked_
(the Target challenged, refused, or rate-limited the scan), or _Unreachable_
(the Entered Address never answered). Only a Complete scan with no Findings may
be described as having found nothing.
_Avoid_: Status, result, state

**Report**:
The self-contained document a scan produces for a person to read: the Target,
its Findings, and a Coverage Statement. It stands alone, independent of the
scanner that made it.
_Avoid_: Results page, dashboard, output

**Coverage Statement**:
The part of a Report that says what the scan did and did not examine: how many
Scanned Pages, whether the Page Budget cut it short, how many linked pages did
not load, how many pages the Target asked crawlers to stay out of, how current
the Advisories were, and what a Passive Scan cannot see.
_Avoid_: Disclaimer, limitations, caveats

**Confidence**:
How directly a Finding was established. _Confirmed_ means the scan observed the
thing itself: a Weakness, or a component identified from the code the Target
served. _Unconfirmed_ means it rests on something less direct: a version the
Target reported about itself, which may be patched, incomplete, or false; or
Served Code that looks like a flaw, which the scan read but did not run.
_Avoid_: Certainty, severity, likelihood

**Severity**:
How serious a Finding is if real: Critical, High, Medium, Low, or
Informational. A Weakness takes the fixed Severity of its Check; a component
Finding takes the highest Severity among its Advisories. There is no overall
grade for a Target.
_Avoid_: Risk, priority, score, grade
