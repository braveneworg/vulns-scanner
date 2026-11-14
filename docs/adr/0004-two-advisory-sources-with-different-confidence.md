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
- Front-end detection uses four of the repository's signature kinds: the
  address a script is served from, its file name, expressions evaluated in the
  running page, and text inside script files. The last is what finds a library
  bundled into a Target's own code. Its hash and syntax-tree signatures, and
  its list of backdoored scripts, are not used.
- File-content signatures are third-party regular expressions run over script
  text the Target controls. One of them took 203 seconds on a 2.4 MB file
  written to make it backtrack; ordinary 3 MB bundles take about a quarter of
  a second for all 208. So the matching never runs in the app's own process
  (ADR 0003): a script that takes longer than three seconds, or is larger than
  5 MB, is skipped and counted in the Coverage Statement.
- A saved result keeps every Detected Component with where it was seen, so it
  can be matched again against newer Advisory data without a new scan. It
  cannot gain a library the scan did not recognise at the time: script files
  are not kept.
- The public NVD API allows 5 requests per rolling 30 seconds without a key and
  50 with one, so lookups are cached per component version and a scan must not
  depend on a key being present.
- The completeness of NVD's product-to-vulnerability mapping for recent entries
  was not verified when this was written. Check it before relying on NVD alone;
  if recent entries are unmapped, the Coverage Statement must say so.
