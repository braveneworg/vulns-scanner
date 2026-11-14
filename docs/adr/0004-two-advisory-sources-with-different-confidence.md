# Two Advisory sources, reported at different Confidence

Advisories come from two sources because no single one covers both kinds of
Detected Component. Front-end libraries use the Retire.js repository, which
supplies detection signatures and vulnerable version ranges together. Server
software, frameworks and CMSs that announce a version are matched against the
NVD. Advisory matching for server software is a product requirement; limiting
the first version to front-end libraries was proposed and rejected.

The two are not equally trustworthy, and the Report must not present them as if
they were. A front-end match is Confirmed: the scan read the code the Target
served. A server match is always Unconfirmed: it rests on a self-reported
banner, distributions patch vulnerabilities without changing the version number
(`Apache/2.4.41 (Ubuntu)` matches dozens of NVD entries a patched server has
already fixed), and many entries apply only when a module the scan cannot see is
enabled.

## Consequences

- One Finding per Detected Component, listing its Advisories — never one
  Finding per Advisory, or a single banner floods the Report.
- Advisory data is kept in a local copy and every Report states its date.
- The Retire.js repository is Apache-2.0, so an unmodified copy is committed
  under `data/advisories/` with its licence text and the commit it came from.
  It goes stale unless refreshed by hand; `data/advisories/README.md` says how.
- Front-end detection uses three of the repository's signature kinds: the
  address a script is served from, its file name, and expressions evaluated in
  the running page. Its file-content signatures are not used yet. They are
  third-party regular expressions that would run over megabytes of
  Target-supplied script, and one slow match would freeze the app's single
  thread, Cancel button included. Until that matching is isolated (a worker or
  the browser itself), a library bundled into a Target's own script files goes
  undetected, and the Coverage Statement says so.
- The public NVD API allows 5 requests per rolling 30 seconds without a key and
  50 with one, so lookups are cached per component version and a scan must not
  depend on a key being present.
- The completeness of NVD's product-to-vulnerability mapping for recent entries
  was not verified when this was written. Check it before relying on NVD alone;
  if recent entries are unmapped, the Coverage Statement must say so.
