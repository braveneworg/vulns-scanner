/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/**
 * The Mozilla Public License covers a file once its notice is attached to it:
 * "Covered Software" is, in the licence's own words, source "to which the
 * initial Contributor has attached the notice in Exhibit A". A file added
 * without the notice would sit in the repository under no stated terms, so
 * this spec fails until it has one.
 */
const REPO_ROOT = join(import.meta.dirname, '..');

/** Source the project writes: its code, its stylesheet and its git hooks. */
const SOURCE = /\.(?:ts|tsx|js|mjs|css|sh)$|^\.husky\/[a-z-]+$/;

/**
 * Third-party files, which keep the licence they came under and so must not
 * carry this one's notice: the shadcn/ui components and stylesheet (MIT) and
 * the Retire.js data (Apache-2.0). A spec written here for one of those
 * components is the project's own.
 */
const THIRD_PARTY = [/^src\/components\/ui\/(?!.*\.spec\.tsx$)/, /^src\/app\/shadcn\.css$/, /^data\//];

/**
 * The line above the notice, naming who holds the copyright and from which
 * year. Neither the licence's text nor its notice names a holder, so a file
 * read on its own would otherwise say what its terms are and not whose it is.
 * Any holder passes: a file written by someone else names its own.
 */
const COPYRIGHT_LINE = /^Copyright \(c\) \d{4} \S.*$/;

const inOneLine = (text: string): string => text.replaceAll(/\s+/g, ' ').trim();

/** The notice as the licence gives it, in Exhibit A of the LICENSE file itself. */
const noticeInLicence = (): string => {
  const licence = readFileSync(join(REPO_ROOT, 'LICENSE'), 'utf8');
  const [, afterHeading = ''] = licence.split(/^Exhibit A - Source Code Form License Notice\n-+\n/m);
  const [notice = ''] = afterHeading.split(/\n\n/);

  return inOneLine(notice);
};

const trackedFiles = (): string[] =>
  execFileSync('git', ['ls-files'], { cwd: REPO_ROOT, encoding: 'utf8' }).split('\n').filter(Boolean);

const isThirdParty = (file: string): boolean => THIRD_PARTY.some((pattern) => pattern.test(file));

/** The top of a file, below any `#!` line, with its comment marks taken off, as one line of words. */
const topOf = (file: string): string =>
  inOneLine(
    readFileSync(join(REPO_ROOT, file), 'utf8')
      .replace(/^#!.*\n/, '')
      .slice(0, 600)
      .replaceAll(/^\s*(?:\/\*|\*\/|\*|#|\/\/) ?/gm, '')
      .replaceAll('*/', '')
  );

describe('the licence notice', () => {
  const notice = noticeInLicence();
  const files = trackedFiles().filter((file) => SOURCE.test(file));

  it('is the one the licence gives in its Exhibit A', () => {
    expect(notice).toBe(
      'This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.'
    );
  });

  it('is at the top of every source file the project wrote', () => {
    const without = files.filter((file) => !isThirdParty(file) && !topOf(file).includes(notice));

    expect(without).toEqual([]);
  });

  it('has above it only a line naming the copyright holder and the year', () => {
    const without = files.filter((file) => {
      const [aboveNotice = ''] = topOf(file).split(notice);

      return !isThirdParty(file) && !COPYRIGHT_LINE.test(aboveNotice.trim());
    });

    expect(without).toEqual([]);
  });

  it('is on no third-party file, each of which keeps the licence it came under', () => {
    const wronglyMarked = files.filter((file) => isThirdParty(file) && topOf(file).includes(notice));

    expect(wronglyMarked).toEqual([]);
  });
});
