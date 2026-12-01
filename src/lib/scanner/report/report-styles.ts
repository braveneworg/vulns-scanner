/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * The Report's stylesheet, inlined into the document. It must stay free of
 * anything that loads a resource (no web fonts, images or imports): the Report
 * is read offline and its Content-Security-Policy would block them anyway.
 */
export const REPORT_STYLES = `
:root {
  color-scheme: light dark;
  --page: #f6f6f4; --surface: #ffffff; --ink: #1b1d21; --muted: #5d636e; --rule: #dcdcd6;
  --critical: #a1122a; --high: #c2410c; --medium: #a16207; --low: #1d5fa8; --informational: #5d636e;
}
@media (prefers-color-scheme: dark) {
  :root {
    --page: #131417; --surface: #1c1e23; --ink: #ecedf0; --muted: #a2a8b3; --rule: #33363d;
    --critical: #ff6b81; --high: #fb923c; --medium: #facc15; --low: #7cb7f5; --informational: #a2a8b3;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 16px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 52rem; margin: 0 auto; padding: 2rem 1rem 4rem; }
h1 { font-size: 1.6rem; margin: 0 0 1rem; }
h2 { font-size: 1.2rem; margin: 0 0 0.75rem; }
h3 { font-size: 1.05rem; margin: 0 0 0.4rem; }
h4 { font-size: 0.8rem; margin: 1rem 0 0.3rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
section, header { margin-bottom: 2rem; }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; margin: 0; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9rem; }
.outcome { background: var(--surface); border: 1px solid var(--rule); border-left: 6px solid var(--low); border-radius: 6px; padding: 1rem 1.25rem; }
.outcome-incomplete { border-left-color: var(--high); }
.outcome p { margin: 0.4rem 0 0; }
.counts { display: flex; flex-wrap: wrap; gap: 0.5rem; list-style: none; margin: 0 0 1.25rem; padding: 0; }
.counts li { background: var(--surface); border: 1px solid var(--rule); border-top: 4px solid var(--accent); border-radius: 6px; padding: 0.5rem 0.9rem; min-width: 6.5rem; }
.counts strong { display: block; font-size: 1.5rem; line-height: 1.2; }
.finding { background: var(--surface); border: 1px solid var(--rule); border-left: 6px solid var(--accent); border-radius: 6px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
.finding p { margin: 0.5rem 0; }
.labels span { display: inline-block; border: 1px solid var(--rule); border-radius: 999px; padding: 0 0.6rem; font-size: 0.8rem; color: var(--muted); }
.labels .severity { border-color: var(--accent); color: var(--accent); font-weight: 600; }
.severity-critical { --accent: var(--critical); }
.severity-high { --accent: var(--high); }
.severity-medium { --accent: var(--medium); }
.severity-low { --accent: var(--low); }
.severity-informational { --accent: var(--informational); }
.sightings, .coverage ul { margin: 0; padding-left: 1.2rem; }
.address { overflow-wrap: anywhere; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }
code { display: block; margin-top: 0.25rem; padding: 0.3rem 0.5rem; background: var(--page); border-radius: 4px; overflow-wrap: anywhere; white-space: pre-wrap; font-size: 0.85rem; }
.advisories { list-style: none; margin: 0.5rem 0; padding: 0; }
.advisories li { border-left: 3px solid var(--accent); padding: 0.3rem 0 0.3rem 0.75rem; margin-bottom: 0.5rem; }
.advisories .severity { color: var(--accent); font-weight: 600; }
.advisories .address, .advisory-facts { display: block; color: var(--muted); font-size: 0.85rem; }
details { margin: 0.5rem 0; }
summary { cursor: pointer; font-weight: 600; }
.partial { border: 1px dashed var(--high); border-radius: 6px; padding: 0.5rem 0.75rem; }
.coverage { color: var(--muted); }
.coverage h2, .coverage h3 { color: var(--ink); }
`;
