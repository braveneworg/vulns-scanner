# Served Code is matched against patterns, never run or traced

The scan was extended to look for vulnerabilities in the scripts and HTML a
Target serves, beyond libraries with published Advisories: credentials, code
that is unsafe as written, and scripts from sources known to be compromised.
We decided that every Check which examines Served Code does it by handing
regular expressions to the browser, which matches them in the blank page of
ADR 0003 and reports what matched. Nothing is parsed, nothing is run, and no
value is followed from one statement to the next.

That is a deliberate ceiling on what the scan can claim. A pattern can show
that code is written a certain way. It cannot show that the code is reached,
or that nothing elsewhere makes it safe.

## Consequences

- A code pattern must recognise something unsafe as written, within a single
  expression. `innerHTML` being assigned is not a Weakness: every bundle does
  it. The Check for DOM-based cross-site scripting reports only a write
  (`document.write`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, jQuery
  `html()`, `eval`, `new Function`) whose own expression reads text an attacker
  chooses (`location.hash`, `.search`, `.href`, `document.URL`, `.referrer`,
  `window.name`), with nothing in between that encodes or sanitises it. A
  semicolon, a brace or a comma ends the expression, which is what keeps one
  statement of a minified file from being read together with the next.
- The same flaw written through a variable, a helper or another file is not
  recognised. Prefer that miss to the alternative: a Check that fires on most
  Targets teaches the reader to skip it. The Coverage Statement says what
  reading code this way cannot see.
- A match is not proof, so both Checks that read what code does report
  **Unconfirmed**: the one above, and the one for a sign-in token kept in web
  storage. Neither can tell code that runs from code that is never called or
  sits in a comment. A Weakness was always Confirmed before this; a Check may
  now say otherwise (`Check.confidence`), and the glossary's definition of
  Confidence was widened to cover Served Code that looks like a flaw. A secret
  stays Confirmed, because there the text is the thing itself: a credential
  that is in the file has been published, whether or not anything uses it.
- The page's own HTML is read without the text a visitor reads. Pages show
  private keys and code samples in tutorials, and reporting those would bury
  real leaks. Two costs are accepted. A credential printed visibly on a page
  is not reported. And a framework that ships a page's text inside an inline
  script (Next.js does) defeats the distinction, so a tutorial built that way
  can still be reported for what it shows.
- A secret is still masked inside the browser and never leaves it. Unsafe code
  is not a secret: the code that matched is quoted in the Report, on one line
  and cut off at 200 characters, because a finding in a minified file is
  useless without something to search for.
- Every repetition in a pattern is bounded and none is nested, because the
  text is the Target's. Measured on 2026-11-27 in the Chromium the scan uses
  (159): all 25 patterns over 4.8 MB of repeated react-dom took about 30 ms,
  and so did 4 MB written to make them backtrack. They found nothing in
  react-dom's production or development builds or in date-fns. They share the
  three-second and 5 MB limits of ADR 0004, and what exceeds them is counted
  in the Coverage Statement.
- The Check for scripts from a compromised source reads no code. It compares
  the addresses an Observation already holds with a fixed list of domains; see
  ADR 0004 for why that list is kept in the catalogue.
- A password form is reported for submitting with GET only when the form says
  `method="get"`. A form with no method submits with GET too, but that is how
  a form handled by script is usually written.
- These were considered as Checks and left out as noise. Do not add them
  without evidence that they have become rare or checkable:
  - any use of `eval`, `innerHTML` or `document.write` on its own;
  - `postMessage` with a `*` target, which the common `setImmediate` polyfill
    uses to post a counter to its own window;
  - a `message` listener without an origin check, which no pattern can tell
    from one that checks it two lines later;
  - `target="_blank"` without `rel="noopener"`, which current browsers already
    treat as `noopener`;
  - a third-party stylesheet without an integrity hash, which Google Fonts
    cannot carry because its stylesheet differs by browser;
  - a frame without `sandbox`, and comments that merely contain words such as
    "TODO" or "password".

## Considered Options

- **Following values through a parsed syntax tree** — finds a flaw written
  through variables, which patterns cannot. Rejected for now: it needs a
  JavaScript parser running over hostile, multi-megabyte minified files, where
  whole-program analysis is slow and still guesses at what a function returns.
  It would raise recall, not turn Unconfirmed into Confirmed.
- **Confirming by trying it** — load the page with a marker in its address and
  see whether the marker reaches the page as HTML. This is the only option
  that would make the Finding Confirmed. Rejected: a crafted address is an
  injection payload, which ADR 0001 rules out for a tool that scans Targets
  its user does not own.
- **Reporting every dangerous write** — simplest, and what many scanners do.
  Rejected because it reports nearly every Target.
