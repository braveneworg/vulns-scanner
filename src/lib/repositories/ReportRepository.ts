/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import * as path from 'node:path';

import type { Outcome } from '@/lib/scanner/types/Outcome';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';
import { reportIdSchema, scanResultSchema } from '@/lib/validation/scan-result';

/** Inside the project and git-ignored. Past Reports are listed by reading it; there is no database. */
export const REPORTS_DIRECTORY = path.join(process.cwd(), 'reports');

const MAX_HOST_LENGTH = 80;
const RESULT_EXTENSION = '.json';

export interface ReportSummary {
  id: string;
  enteredAddress: string;
  target: string | null;
  outcome: Outcome;
  startedAt: string;
  findingCount: number;
}

/**
 * The files a Report is kept in. It writes what it is given: that the document
 * is the rendering of the result beside it is kept by `ReportService`, the
 * only caller of `save` and `replace`.
 */
export interface ReportRepository {
  /** Writes the Report and, beside it, the structured result. Returns the Report's id. */
  save: (result: ScanResult, reportHtml: string) => Promise<string>;
  /** Overwrites a saved Report and its result, for a re-check against newer Advisory data. */
  replace: (id: string, result: ScanResult, reportHtml: string) => Promise<void>;
  /** The structured result saved with a Report, or null when the id is malformed, missing or no longer valid. */
  readResult: (id: string) => Promise<ScanResult | null>;
  /** The saved Report, or null when the id is malformed or nothing is saved under it. */
  readHtml: (id: string) => Promise<string | null>;
  /** Every saved Report, newest first. Files that are not valid results are skipped. */
  list: () => Promise<ReportSummary[]>;
}

const hostOf = ({ target, enteredAddress }: ScanResult): string =>
  target === null ? enteredAddress : new URL(target).host;

/** `20261114T100000123Z-www.example.com` — sortable by time, and safe as a file name whatever was entered. */
const toReportId = (result: ScanResult): string => {
  const timestamp = result.startedAt.replaceAll(/[-:.]/g, '');
  const host = hostOf(result)
    .toLowerCase()
    .replaceAll(/[^a-z0-9.-]/g, '-')
    .slice(0, MAX_HOST_LENGTH);

  return `${timestamp}-${host}`;
};

const readOrNull = async (filePath: string): Promise<string | null> => {
  try {
    return await readFile(filePath, 'utf8');
  } catch {
    return null;
  }
};

const parseJson = (text: string): unknown => {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
};

const readResultFile = async (directory: string, id: string): Promise<ScanResult | null> => {
  const text = await readOrNull(path.join(directory, `${id}${RESULT_EXTENSION}`));
  const parsed = scanResultSchema.safeParse(parseJson(text ?? ''));

  return parsed.success ? parsed.data : null;
};

const summarise = async (directory: string, id: string): Promise<ReportSummary | null> => {
  const result = await readResultFile(directory, id);

  if (result === null) {
    return null;
  }

  const { enteredAddress, target, outcome, startedAt, findings } = result;

  return { id, enteredAddress, target, outcome, startedAt, findingCount: findings.length };
};

const writeReport = async (directory: string, id: string, result: ScanResult, reportHtml: string): Promise<void> => {
  await mkdir(directory, { recursive: true });
  await Promise.all([
    writeFile(path.join(directory, `${id}.html`), reportHtml, 'utf8'),
    writeFile(path.join(directory, `${id}${RESULT_EXTENSION}`), JSON.stringify(result, null, 2), 'utf8'),
  ]);
};

const listIds = async (directory: string): Promise<string[]> => {
  try {
    const fileNames = await readdir(directory);

    return fileNames
      .filter((fileName) => fileName.endsWith(RESULT_EXTENSION))
      .map((fileName) => fileName.slice(0, -RESULT_EXTENSION.length))
      .filter((id) => reportIdSchema.safeParse(id).success);
  } catch {
    // The folder is created by the first save; until then there are no Reports.
    return [];
  }
};

export const createReportRepository = (directory: string = REPORTS_DIRECTORY): ReportRepository => ({
  save: async (result, reportHtml) => {
    const id = toReportId(result);

    await writeReport(directory, id, result, reportHtml);

    return id;
  },

  replace: async (id, result, reportHtml) => {
    if (!reportIdSchema.safeParse(id).success) {
      throw new Error('Not a Report id.');
    }

    await writeReport(directory, id, result, reportHtml);
  },

  readResult: async (id) => (reportIdSchema.safeParse(id).success ? readResultFile(directory, id) : null),

  // The id is validated before it is joined to a path: it is the only part of
  // a file name that arrives from a request.
  readHtml: async (id) =>
    reportIdSchema.safeParse(id).success ? readOrNull(path.join(directory, `${id}.html`)) : null,

  list: async () => {
    const ids = await listIds(directory);
    const summaries = await Promise.all(ids.map((id) => summarise(directory, id)));

    return summaries
      .filter((summary) => summary !== null)
      .toSorted((first, second) => second.id.localeCompare(first.id));
  },
});
