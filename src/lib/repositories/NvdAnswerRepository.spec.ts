/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

import type { NvdAnswer } from '@/lib/validation/nvd-response';

import { createNvdAnswerRepository, NVD_ANSWERS_DIRECTORY } from './NvdAnswerRepository';

const CPE = 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*';
const FILE_NAME = 'cpe_2.3_a_f5_nginx_1.18.0_-_-_-_-_-_-_-.json';

const ANSWER: NvdAnswer = {
  cpeName: CPE,
  lookedUpAt: '2026-11-14T12:00:00.000Z',
  advisories: [
    {
      summary: 'Description of CVE-2021-23017.',
      severity: 'High',
      identifiers: ['CVE-2021-23017'],
      references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-23017'],
      range: null,
    },
  ],
};

describe('NvdAnswerRepository', () => {
  let directory: string;

  beforeEach(async () => {
    directory = await mkdtemp(path.join(tmpdir(), 'nvd-answers-'));
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  it('keeps answers beside the other Advisory data unless told otherwise', () => {
    expect(NVD_ANSWERS_DIRECTORY).toBe(path.join(process.cwd(), 'data', 'advisories', 'nvd-cache'));
  });

  it('reads back the answer it saved for a product and version', async () => {
    const repository = createNvdAnswerRepository(directory);

    await repository.save(ANSWER);

    await expect(repository.read(CPE)).resolves.toEqual(ANSWER);
  });

  it('keeps one file per product and version, named safely', async () => {
    await createNvdAnswerRepository(directory).save(ANSWER);

    await expect(readdir(directory)).resolves.toEqual([FILE_NAME]);
  });

  it('makes the folder it keeps answers in when that does not exist yet', async () => {
    const missing = path.join(directory, 'not', 'yet');

    await createNvdAnswerRepository(missing).save(ANSWER);

    await expect(readdir(missing)).resolves.toEqual([FILE_NAME]);
  });

  it('replaces an earlier answer for the same product and version', async () => {
    const repository = createNvdAnswerRepository(directory);
    const later = { ...ANSWER, lookedUpAt: '2026-11-15T12:00:00.000Z', advisories: [] };

    await repository.save(ANSWER);
    await repository.save(later);

    await expect(repository.read(CPE)).resolves.toEqual(later);
  });

  it('has no answer for a product and version it never saved one for', async () => {
    await expect(createNvdAnswerRepository(directory).read(CPE)).resolves.toBeNull();
  });

  it.each([
    ['is not JSON', '{ not json'],
    ['is JSON of another shape, as an older version may have written', JSON.stringify({ cpeName: CPE })],
  ])('treats a saved file that %s as having no answer', async (_description, contents) => {
    await writeFile(path.join(directory, FILE_NAME), contents, 'utf8');

    await expect(createNvdAnswerRepository(directory).read(CPE)).resolves.toBeNull();
  });
});
