/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { CodePattern } from '@/lib/scanner/types/CodePattern';

/**
 * The unsafe code the scan looks for inside script files and the page's own
 * HTML. The scan reads code; it never runs it and cannot follow a value from
 * one statement to the next (ADR 0005). So each pattern recognises one thing
 * that is unsafe as written, within a single expression, and prefers missing a
 * flaw to reporting ordinary code: every bundle assigns to `innerHTML`, and a
 * Report that listed each one would bury the few that matter.
 *
 * The patterns are handed to the browser, which does the matching and reports
 * the code that matched. They run over text the Target controls, so every
 * repetition in them is bounded and none is nested. Where letter case does not
 * matter a pattern says so with `ignoreCase`, never with an inline `(?i:…)`
 * group: one such pattern matched in the scan's Chromium and silently did not
 * in the Node the specs run on, and a pattern has to mean the same in both.
 */

/** Text an attacker can choose is written into the page as HTML, or run as code. */
export const ADDRESS_INTO_PAGE = 'address-into-page';

/** A sign-in token or a password is kept in web storage. */
export const STORED_CREDENTIAL = 'stored-credential';

/**
 * What an attacker chooses by crafting a link: the page's address, the address
 * the visitor came from, and the window's name. It must be read, not assigned
 * or merely compared, measured or searched. A router's `props.location` is not
 * the window's and is left alone.
 */
const ATTACKER_TEXT = [
  String.raw`(?<![\w$.])(?:(?:window|document|self|top|parent)\.)?`,
  String.raw`(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer)|window\.name)`,
  String.raw`(?![\w$])(?!\s*(?:=|!=))(?!\.(?:length|indexOf|includes|startsWith|endsWith)\b)`,
].join('');

/**
 * What may stand between the write and the text: the rest of one expression,
 * with nothing in it that makes the text harmless. A semicolon, a brace or a
 * comma ends the expression, which is what keeps one statement of a minified
 * file from being read together with the next.
 */
const SAME_EXPRESSION = String.raw`(?:(?![Ss]anitiz|encodeURI|(?<!un)[Ee]scape)[^;{},]){0,120}?`;

/** The ways a script turns text into HTML or code. */
const WRITES: readonly string[] = [
  String.raw`document\.write(?:ln)?\(`,
  String.raw`\.(?:inner|outer)HTML\s*\+?=(?!=)`,
  String.raw`\.insertAdjacentHTML\(\s*["'\x60][A-Za-z]{1,12}["'\x60]\s*,`,
  // jQuery's html(), when it is given something to write.
  String.raw`\.html\((?!\s*\))`,
  String.raw`(?<![\w$.])(?:(?:window\.)?eval|new\s+Function)\(`,
];

/** A name that says the value is a sign-in token or a password. An anti-forgery or push token is neither. */
const CREDENTIAL_NAME = String.raw`(?:(?<![a-z])(?:access|refresh|id|auth|session|bearer|user|login|api)[_.-]?token|jwt|passw(?:or)?d|secret)`;

const WEB_STORAGE = String.raw`(?:local|session)Storage`;

export const CODE_PATTERNS: readonly CodePattern[] = [
  ...WRITES.map((write) => ({ kind: ADDRESS_INTO_PAGE, source: `${write}${SAME_EXPRESSION}${ATTACKER_TEXT}` })),
  // Stored or read back under a name in quotes: either shows where the value is kept.
  {
    kind: STORED_CREDENTIAL,
    source: String.raw`${WEB_STORAGE}\.[sg]etItem\(\s*(["'\x60])(?:token|[^"'\x60]{0,40}?${CREDENTIAL_NAME}[^"'\x60]{0,40}?)\1`,
    ignoreCase: true,
  },
  // Assigned as a property: localStorage.token = …, localStorage["id_token"] = …
  {
    kind: STORED_CREDENTIAL,
    source: String.raw`${WEB_STORAGE}(?:\.|\[\s*["'\x60])(?:(?:access|refresh|id|auth|session|bearer)[_.-]?token|jwt|token)(?:["'\x60]\s*\])?\s*=(?!=)`,
    ignoreCase: true,
  },
];
