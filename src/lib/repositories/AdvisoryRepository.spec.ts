/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { cp, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

import type { Library } from '@/lib/scanner/types/AdvisorySet';

import { ADVISORIES_DIRECTORY, loadAdvisorySet } from './AdvisoryRepository';

const libraryNamed = (libraries: Library[], name: string): Library | undefined =>
  libraries.find((library) => library.name === name);

describe('loadAdvisorySet', () => {
  describe('the copy kept in the repository', () => {
    it('loads, which proves the data still matches the schema after a refresh', async () => {
      const { libraries } = await loadAdvisorySet();

      expect(libraries.length).toBeGreaterThan(50);
    });

    it('states its source and the date it was current as of', async () => {
      await expect(loadAdvisorySet()).resolves.toMatchObject({
        sourceName: 'Retire.js repository',
        asOf: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/),
      });
    });

    it('reads a library’s Advisories with Severity, identifiers and affected range', async () => {
      const { libraries } = await loadAdvisorySet();

      expect(libraryNamed(libraries, 'jquery')?.advisories).toContainEqual({
        summary: 'XSS with location.hash',
        severity: 'Medium',
        identifiers: ['CVE-2011-4969', 'GHSA-579v-mp3v-rrw5'],
        references: expect.arrayContaining(['https://nvd.nist.gov/vuln/detail/CVE-2011-4969']),
        range: { below: '1.6.3' },
      });
    });

    it('reads a library’s address, file-name and runtime signatures', async () => {
      const { libraries } = await loadAdvisorySet();

      expect(libraryNamed(libraries, 'jquery')?.signatures).toMatchObject({
        addressPatterns: [expect.stringContaining('jquery')],
        fileNamePatterns: [expect.stringContaining('jquery-')],
        runtimeExpressions: expect.arrayContaining([
          '(window.jQuery || window.$ || window.$jq || window.$j).fn.jquery',
        ]),
      });
    });

    it('leaves out libraries that have no Advisories to match', async () => {
      const { libraries } = await loadAdvisorySet();

      expect(libraries.filter(({ advisories }) => advisories.length === 0)).toEqual([]);
    });
  });

  describe('a damaged copy', () => {
    let directory: string;

    beforeEach(async () => {
      directory = await mkdtemp(path.join(tmpdir(), 'advisories-'));
      await cp(ADVISORIES_DIRECTORY, directory, { recursive: true });
    });

    afterEach(async () => {
      await rm(directory, { recursive: true, force: true });
    });

    const replaceData = (content: string): Promise<void> =>
      writeFile(path.join(directory, 'retire-js-repository.json'), content);

    it('is refused when it is not JSON', async () => {
      await replaceData('{ nope');

      await expect(loadAdvisorySet(directory)).rejects.toThrow('The Retire.js advisory data could not be read.');
    });

    it('is refused when it is not the expected shape', async () => {
      await replaceData(JSON.stringify({ advisories: { jquery: { vulnerabilities: [{ severity: 'spicy' }] } } }));

      await expect(loadAdvisorySet(directory)).rejects.toThrow('The Retire.js advisory data could not be read.');
    });

    it('is refused when its date is missing', async () => {
      await writeFile(path.join(directory, 'retire-js-repository.meta.json'), '{}');

      await expect(loadAdvisorySet(directory)).rejects.toThrow('The Retire.js advisory data could not be read.');
    });

    it('keeps only web addresses as references and tolerates a missing summary', async () => {
      await replaceData(
        JSON.stringify({
          advisories: {
            example: {
              extractors: {},
              vulnerabilities: [
                {
                  below: '2.0.0',
                  atOrAbove: '1.0.0',
                  severity: 'critical',
                  identifiers: { CVE: ['CVE-2000-0001'] },
                  info: ['javascript:alert(1)', 'https://example.com/advisory', 'not an address'],
                },
              ],
            },
          },
        })
      );

      await expect(loadAdvisorySet(directory)).resolves.toMatchObject({
        libraries: [
          {
            name: 'example',
            signatures: { addressPatterns: [], fileNamePatterns: [], runtimeExpressions: [], contentPatterns: [] },
            advisories: [
              {
                summary: 'No summary was published for this Advisory.',
                severity: 'Critical',
                identifiers: ['CVE-2000-0001'],
                references: ['https://example.com/advisory'],
                range: { atOrAbove: '1.0.0', below: '2.0.0' },
              },
            ],
          },
        ],
      });
    });
  });
});
