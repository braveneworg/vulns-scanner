/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * The part of the Robots Exclusion Protocol (RFC 9309) a scan needs: which
 * paths the Target asks all crawlers to stay out of. The scan does not claim a
 * crawler name of its own, so only groups written for `*` apply.
 */

export interface RobotsRule {
  allow: boolean;
  /** The path pattern as written: `*` matches any run of characters, a trailing `$` anchors the end. */
  pattern: string;
}

export type RobotsRules = RobotsRule[];

interface ParserState {
  rules: RobotsRules;
  /** Crawler names of the group being read. */
  agents: string[];
  /** True once the group has a rule, so the next User-agent line starts a new group. */
  groupHasRules: boolean;
}

const RULE_FIELDS = new Map([
  ['allow', true],
  ['disallow', false],
]);

const readLine = (state: ParserState, line: string): ParserState => {
  const [content = ''] = line.split('#');
  const separator = content.indexOf(':');

  if (separator === -1) {
    return state;
  }

  const field = content.slice(0, separator).trim().toLowerCase();
  const value = content.slice(separator + 1).trim();

  if (field === 'user-agent') {
    const agents = state.groupHasRules ? [value] : [...state.agents, value];

    return { rules: state.rules, agents, groupHasRules: false };
  }

  const allow = RULE_FIELDS.get(field);

  if (allow === undefined) {
    return state;
  }

  // An empty Disallow means "nothing is disallowed", so it adds no rule.
  const applies = state.agents.includes('*') && value !== '';
  const rules = applies ? [...state.rules, { allow, pattern: value }] : state.rules;

  return { rules, agents: state.agents, groupHasRules: true };
};

/** Reads a robots.txt file into the rules that apply to every crawler. Anything it does not understand is ignored. */
export const parseRobotsRules = (robotsText: string): RobotsRules =>
  robotsText.split(/\r?\n/).reduce(readLine, { rules: [], agents: [], groupHasRules: false }).rules;

/**
 * Matches a pattern without building a regular expression from Target-supplied
 * text: each literal piece between wildcards is found in turn, left to right.
 */
const matchesPattern = (pattern: string, path: string): boolean => {
  const anchored = pattern.endsWith('$');
  const pieces = (anchored ? pattern.slice(0, -1) : pattern).split('*');
  const [first = '', ...later] = pieces;
  const last = later.pop();

  if (!path.startsWith(first)) {
    return false;
  }

  if (last === undefined) {
    return !anchored || path.length === first.length;
  }

  let position = first.length;

  for (const piece of later) {
    const found = path.indexOf(piece, position);

    if (found === -1) {
      return false;
    }

    position = found + piece.length;
  }

  return anchored ? path.endsWith(last) && path.length - last.length >= position : path.includes(last, position);
};

/**
 * Whether the rules let a crawler request a path (with its query string). The
 * longest matching rule decides; Allow wins a tie; no matching rule means yes.
 */
export const isCrawlAllowed = (rules: RobotsRules, pathAndQuery: string): boolean => {
  const decisive = rules
    .filter(({ pattern }) => matchesPattern(pattern, pathAndQuery))
    .toSorted(
      (first, second) => second.pattern.length - first.pattern.length || Number(second.allow) - Number(first.allow)
    )
    .at(0);

  return decisive?.allow ?? true;
};
