/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { z } from 'zod';

import type { Advisory, Library } from '@/lib/scanner/types/AdvisorySet';
import { SEVERITIES } from '@/lib/scanner/types/Severity';

import { NO_ADVISORY_SUMMARY } from './scan-result';

/**
 * The Retire.js repository file is third-party data: it is validated on load,
 * and only the fields the scanner uses are kept.
 */

/** `high` → `High`. The result is checked against the scanner's own Severity list. */
const severitySchema = z
  .enum(['critical', 'high', 'medium', 'low'])
  .transform((severity) => `${severity.charAt(0).toUpperCase()}${severity.slice(1)}`)
  .pipe(z.enum(SEVERITIES));

const isWebAddress = (text: string): boolean => URL.canParse(text) && /^https?:$/.test(new URL(text).protocol);

const vulnerabilitySchema = z
  .object({
    below: z.string(),
    atOrAbove: z.string().optional(),
    severity: severitySchema,
    identifiers: z
      .object({
        summary: z.string().optional(),
        CVE: z.array(z.string()).default([]),
        githubID: z.string().optional(),
      })
      .default({ CVE: [] }),
    info: z.array(z.string()).default([]),
  })
  .transform(({ below, atOrAbove, severity, identifiers, info }): Advisory => ({
    summary: identifiers.summary ?? NO_ADVISORY_SUMMARY,
    severity,
    identifiers: [...identifiers.CVE, ...(identifiers.githubID === undefined ? [] : [identifiers.githubID])],
    references: info.filter(isWebAddress),
    range: atOrAbove === undefined ? { below } : { atOrAbove, below },
  }));

const librarySchema = z.object({
  vulnerabilities: z.array(vulnerabilitySchema).default([]),
  extractors: z
    .object({
      uri: z.array(z.string()).default([]),
      filename: z.array(z.string()).default([]),
      func: z.array(z.string()).default([]),
      filecontent: z.array(z.string()).default([]),
    })
    .default({ uri: [], filename: [], func: [], filecontent: [] }),
});

/** Parses the repository file into libraries, dropping those with no Advisories to match. */
export const retireRepositorySchema = z
  .object({ advisories: z.record(z.string(), librarySchema) })
  .transform(({ advisories }): Library[] =>
    Object.entries(advisories)
      .map(([name, { vulnerabilities, extractors }]) => ({
        name,
        signatures: {
          addressPatterns: extractors.uri,
          fileNamePatterns: extractors.filename,
          runtimeExpressions: extractors.func,
          contentPatterns: extractors.filecontent,
        },
        advisories: vulnerabilities,
      }))
      .filter((library) => library.advisories.length > 0)
  );

/** The provenance file kept beside the data: where the copy came from and how current it is. */
export const advisoryMetaSchema = z.object({ name: z.string(), asOf: z.iso.datetime() });
