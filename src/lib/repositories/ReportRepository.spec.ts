/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { createReportRepository, type ReportRepository } from './ReportRepository';

vi.mock('server-only', () => ({}));

const buildResult = (overrides: Partial<ScanResult> = {}): ScanResult => ({
  enteredAddress: 'example.com',
  target: 'https://www.example.com',
  outcome: 'Complete',
  outcomeDetail: null,
  startedAt: '2026-11-14T10:00:00.123Z',
  finishedAt: '2026-11-14T10:00:05.000Z',
  scannedPages: [{ address: 'https://www.example.com/' }],
  findings: [
    {
      kind: 'weakness',
      checkId: 'missing-referrer-policy',
      area: 'Headers',
      title: 'Missing Referrer-Policy',
      severity: 'Low',
      confidence: 'Confirmed',
      explanation: 'The page sets no Referrer-Policy.',
      remediation: 'Send a Referrer-Policy header.',
      sightings: [{ pageAddress: 'https://www.example.com/', evidence: [] }],
    },
  ],
  pageBudget: 25,
  pagesAskedToAvoid: 0,
  pagesNotLoaded: 0,
  robotsFile: 'missing',
  advisorySource: 'Retire.js repository',
  advisoriesAsOf: '2026-11-11T21:21:53Z',
  advisoriesRecheckedAt: null,
  unexaminedScriptCount: 0,
  detectedComponents: [{ name: 'jquery', version: '3.7.1', identifiedFrom: 'served-code', sightings: [] }],
  checksPerformed: ['Missing Referrer-Policy'],
  ...overrides,
});

describe('ReportRepository', () => {
  let directory: string;
  let repository: ReportRepository;

  beforeEach(async () => {
    directory = await mkdtemp(path.join(tmpdir(), 'reports-'));
    repository = createReportRepository(path.join(directory, 'reports'));
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  describe('save', () => {
    it('names the Report after when the scan started and the Target’s host', async () => {
      await expect(repository.save(buildResult(), '<!doctype html>')).resolves.toBe(
        '20261114T100000123Z-www.example.com'
      );
    });

    it('names an Unreachable scan after the Entered Address, made safe for a file name', async () => {
      const result = buildResult({ target: null, enteredAddress: 'Exa mple.com/../../etc/passwd?x=<y>' });

      await expect(repository.save(result, '<!doctype html>')).resolves.toBe(
        '20261114T100000123Z-exa-mple.com-..-..-etc-passwd-x--y-'
      );
    });

    it('creates the reports folder and writes the Report with the structured result beside it', async () => {
      await repository.save(buildResult(), '<!doctype html>');

      await expect(readdir(path.join(directory, 'reports'))).resolves.toEqual([
        '20261114T100000123Z-www.example.com.html',
        '20261114T100000123Z-www.example.com.json',
      ]);
    });

    it('saves the structured result so the Report can be regenerated', async () => {
      const id = await repository.save(buildResult(), '<!doctype html>');
      const saved: unknown = JSON.parse(await readFile(path.join(directory, 'reports', `${id}.json`), 'utf8'));

      expect(saved).toEqual(buildResult());
    });
  });

  describe('readHtml', () => {
    it('returns a saved Report', async () => {
      const id = await repository.save(buildResult(), '<!doctype html><p>hello</p>');

      await expect(repository.readHtml(id)).resolves.toBe('<!doctype html><p>hello</p>');
    });

    it('returns null for a Report that does not exist', async () => {
      await expect(repository.readHtml('20200101T000000000Z-nothing.example')).resolves.toBeNull();
    });

    it.each(['../secret', '..', 'a/b', '20261114T100000123Z-www.example.com.html', '', '20261114T100000123Z-%2e%2e'])(
      'returns null for the malformed id %j without touching the file system',
      async (id) => {
        await writeFile(path.join(directory, 'secret.html'), 'private');

        await expect(repository.readHtml(id)).resolves.toBeNull();
      }
    );
  });

  describe('readResult', () => {
    it('returns the structured result saved with a Report', async () => {
      const id = await repository.save(buildResult(), '<!doctype html>');

      await expect(repository.readResult(id)).resolves.toEqual(buildResult());
    });

    it('returns null for a Report that does not exist', async () => {
      await expect(repository.readResult('20200101T000000000Z-nothing.example')).resolves.toBeNull();
    });

    it('returns null for a malformed id', async () => {
      await expect(repository.readResult('../secret')).resolves.toBeNull();
    });

    it('reads a result saved before pages that did not load were counted, as having none', async () => {
      const { pagesNotLoaded: _added, ...older } = buildResult();
      const id = await repository.save(buildResult(), '<!doctype html>');

      await writeFile(path.join(directory, 'reports', `${id}.json`), JSON.stringify(older));

      await expect(repository.readResult(id)).resolves.toMatchObject({ pagesNotLoaded: 0 });
    });

    it('reads back what the NVD listed for each Detected Component, so a re-check can use it', async () => {
      const result = buildResult({
        detectedComponents: [
          {
            name: 'jquery',
            version: '1.12.4',
            identifiedFrom: 'served-code',
            sightings: [],
            nvd: {
              status: 'found',
              lookedUpAt: '2026-11-28T12:00:00.000Z',
              advisories: [
                {
                  summary: 'Description of CVE-2020-11023.',
                  severity: 'Medium',
                  identifiers: ['CVE-2020-11023'],
                  references: ['https://nvd.nist.gov/vuln/detail/CVE-2020-11023'],
                  range: null,
                  knownExploitedSince: '2025-01-23',
                },
              ],
            },
          },
          {
            name: 'vue',
            version: '2.6.10',
            identifiedFrom: 'served-code',
            sightings: [],
            nvd: { status: 'unavailable' },
          },
          {
            name: 'sessvars',
            version: '1.0',
            identifiedFrom: 'served-code',
            sightings: [],
            nvd: { status: 'not-known' },
          },
        ],
      });
      const id = await repository.save(result, '<!doctype html>');

      await expect(repository.readResult(id)).resolves.toEqual(result);
    });

    it('returns null when what the NVD listed for a component is not in the shape the scanner saves', async () => {
      const id = await repository.save(buildResult(), '<!doctype html>');
      const damaged = buildResult({
        detectedComponents: [{ name: 'jquery', version: '3.7.1', identifiedFrom: 'served-code', sightings: [] }],
      });
      const withBadLookup = {
        ...damaged,
        detectedComponents: [{ ...damaged.detectedComponents[0], nvd: { status: 'found' } }],
      };

      await writeFile(path.join(directory, 'reports', `${id}.json`), JSON.stringify(withBadLookup));

      await expect(repository.readResult(id)).resolves.toBeNull();
    });

    it('returns null when the saved file is no longer a valid result', async () => {
      const id = await repository.save(buildResult(), '<!doctype html>');

      await writeFile(path.join(directory, 'reports', `${id}.json`), '{"outcome":"Splendid"}');

      await expect(repository.readResult(id)).resolves.toBeNull();
    });
  });

  describe('replace', () => {
    it('overwrites a saved Report and its result under the same id', async () => {
      const id = await repository.save(buildResult(), '<!doctype html><p>old</p>');
      const rechecked = buildResult({ advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z' });

      await repository.replace(id, rechecked, '<!doctype html><p>new</p>');

      await expect(Promise.all([repository.readHtml(id), repository.readResult(id)])).resolves.toEqual([
        '<!doctype html><p>new</p>',
        rechecked,
      ]);
    });

    it('adds no new files', async () => {
      const id = await repository.save(buildResult(), '<!doctype html>');

      await repository.replace(id, buildResult(), '<!doctype html>');

      await expect(readdir(path.join(directory, 'reports'))).resolves.toHaveLength(2);
    });

    it('refuses a malformed id', async () => {
      await expect(repository.replace('../secret', buildResult(), 'x')).rejects.toThrow('Not a Report id.');
    });
  });

  describe('list', () => {
    it('returns nothing when the reports folder does not exist yet', async () => {
      await expect(repository.list()).resolves.toEqual([]);
    });

    it('summarises each saved Report', async () => {
      const id = await repository.save(buildResult(), '<!doctype html>');

      await expect(repository.list()).resolves.toEqual([
        {
          id,
          enteredAddress: 'example.com',
          target: 'https://www.example.com',
          outcome: 'Complete',
          startedAt: '2026-11-14T10:00:00.123Z',
          findingCount: 1,
        },
      ]);
    });

    it('lists the newest Report first', async () => {
      const older = await repository.save(buildResult({ startedAt: '2026-11-13T09:00:00.000Z' }), '<!doctype html>');
      const newer = await repository.save(buildResult({ startedAt: '2026-11-14T09:00:00.000Z' }), '<!doctype html>');

      await expect(repository.list()).resolves.toMatchObject([{ id: newer }, { id: older }]);
    });

    it('skips a result file that is not valid JSON', async () => {
      const id = await repository.save(buildResult(), '<!doctype html>');

      await writeFile(path.join(directory, 'reports', '20261115T000000000Z-broken.json'), '{ nope');

      await expect(repository.list()).resolves.toMatchObject([{ id }]);
    });

    it('skips a result file that is not a scan result', async () => {
      const id = await repository.save(buildResult(), '<!doctype html>');

      await writeFile(path.join(directory, 'reports', '20261115T000000000Z-odd.json'), '{"outcome":"Splendid"}');

      await expect(repository.list()).resolves.toMatchObject([{ id }]);
    });

    it('ignores files that are not saved results', async () => {
      await repository.save(buildResult(), '<!doctype html>');
      await writeFile(path.join(directory, 'reports', 'notes.json'), '{}');

      await expect(repository.list()).resolves.toHaveLength(1);
    });
  });
});
