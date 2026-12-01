/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import * as path from 'node:path';

import { type NvdAnswer, nvdAnswerSchema } from '@/lib/validation/nvd-response';

/**
 * The answers the NVD gave, kept so that a repeated lookup need not ask again
 * and an old answer can stand in when the NVD cannot be reached. One JSON
 * file per product and version, in a git-ignored folder beside the other
 * Advisory data. Only the NVD lookup uses this.
 */
export const NVD_ANSWERS_DIRECTORY = path.join(process.cwd(), 'data', 'advisories', 'nvd-cache');

export interface NvdAnswerRepository {
  /** The answer saved for a product and version, or null when none is saved or it can no longer be read. */
  read: (cpeName: string) => Promise<NvdAnswer | null>;
  /** Keeps an answer, in place of any earlier one for the same product and version. */
  save: (answer: NvdAnswer) => Promise<void>;
}

/** A CPE name holds colons and asterisks, which not every file system accepts in a file name. */
const fileFor = (directory: string, cpeName: string): string =>
  path.join(directory, `${cpeName.replaceAll(':', '_').replaceAll('*', '-')}.json`);

export const createNvdAnswerRepository = (directory: string = NVD_ANSWERS_DIRECTORY): NvdAnswerRepository => ({
  read: async (cpeName) => {
    try {
      return nvdAnswerSchema.parse(JSON.parse(await readFile(fileFor(directory, cpeName), 'utf8')));
    } catch {
      // Missing, damaged or written by an older version: the same as having no answer.
      return null;
    }
  },
  save: async (answer) => {
    await mkdir(directory, { recursive: true });
    await writeFile(fileFor(directory, answer.cpeName), JSON.stringify(answer, null, 2), 'utf8');
  },
});
