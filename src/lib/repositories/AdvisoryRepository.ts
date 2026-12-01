/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import { readFile } from 'node:fs/promises';
import * as path from 'node:path';

import type { AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import { advisoryMetaSchema, retireRepositorySchema } from '@/lib/validation/retire-repository';

/** The local copies of Advisory data (ADR 0004). See `data/advisories/README.md` for refreshing them. */
export const ADVISORIES_DIRECTORY = path.join(process.cwd(), 'data', 'advisories');

const DATA_FILE = 'retire-js-repository.json';
const META_FILE = 'retire-js-repository.meta.json';
const UNREADABLE = 'The Retire.js advisory data could not be read.';

const readJson = async (directory: string, fileName: string): Promise<unknown> =>
  JSON.parse(await readFile(path.join(directory, fileName), 'utf8'));

/**
 * Loads the local copy of the Retire.js repository with the date it was
 * current as of. Rejects with one plain message if either file is missing,
 * damaged or no longer the expected shape.
 */
export const loadAdvisorySet = async (directory: string = ADVISORIES_DIRECTORY): Promise<AdvisorySet> => {
  try {
    const [data, meta] = await Promise.all([readJson(directory, DATA_FILE), readJson(directory, META_FILE)]);
    const { name, asOf } = advisoryMetaSchema.parse(meta);

    return { sourceName: name, asOf, libraries: retireRepositorySchema.parse(data) };
  } catch (cause) {
    throw new Error(UNREADABLE, { cause });
  }
};
