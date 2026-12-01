/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import { z } from 'zod';

import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import type { Severity } from '@/lib/scanner/types/Severity';

import { advisorySchema, NO_ADVISORY_SUMMARY } from './scan-result';

/**
 * An answer from the NVD CVE API 2.0 is external input. Only the fields the
 * scanner uses are read; the shape was checked against the live API (ADR 0004).
 */

const MAX_SUMMARY_LENGTH = 300;
const UNRATED: Severity = 'Medium';

const SEVERITIES = new Map<string, Severity>([
  ['CRITICAL', 'Critical'],
  ['HIGH', 'High'],
  ['MEDIUM', 'Medium'],
  ['LOW', 'Low'],
  ['NONE', 'Informational'],
]);

/** Version 2 scores carry the word beside `cvssData`; later versions carry it inside. */
const metricSchema = z.object({
  baseSeverity: z.string().optional(),
  cvssData: z.object({ baseSeverity: z.string().optional() }).optional(),
});

const metricsSchema = z
  .object({
    cvssMetricV40: z.array(metricSchema).default([]),
    cvssMetricV31: z.array(metricSchema).default([]),
    cvssMetricV30: z.array(metricSchema).default([]),
    cvssMetricV2: z.array(metricSchema).default([]),
  })
  .default({ cvssMetricV40: [], cvssMetricV31: [], cvssMetricV30: [], cvssMetricV2: [] });

const shorten = (text: string): string =>
  text.length > MAX_SUMMARY_LENGTH ? `${text.slice(0, MAX_SUMMARY_LENGTH - 1)}…` : text;

const cveSchema = z
  .object({
    cve: z.object({
      id: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
      descriptions: z.array(z.object({ lang: z.string(), value: z.string() })).default([]),
      metrics: metricsSchema,
      cisaExploitAdd: z.string().optional(),
    }),
  })
  .transform(({ cve: { id, descriptions, metrics, cisaExploitAdd } }): Advisory => {
    // The newest scoring version that is present wins.
    const rating = [
      ...metrics.cvssMetricV40,
      ...metrics.cvssMetricV31,
      ...metrics.cvssMetricV30,
      ...metrics.cvssMetricV2,
    ]
      .map(({ baseSeverity, cvssData }) => cvssData?.baseSeverity ?? baseSeverity)
      .find((word) => word !== undefined);
    const summary = descriptions.find(({ lang }) => lang === 'en')?.value;

    return {
      summary: summary === undefined ? NO_ADVISORY_SUMMARY : shorten(summary),
      severity: SEVERITIES.get(rating ?? '') ?? UNRATED,
      identifiers: [id],
      // Built from the validated identifier, not taken from the answer.
      references: [`https://nvd.nist.gov/vuln/detail/${id}`],
      range: null,
      ...(cisaExploitAdd === undefined ? {} : { knownExploitedSince: cisaExploitAdd }),
    };
  });

export const nvdResponseSchema = z.object({ vulnerabilities: z.array(cveSchema) });

/** One answer the NVD gave, as it is kept so that a repeated lookup does not ask again. */
export const nvdAnswerSchema = z.object({
  cpeName: z.string(),
  lookedUpAt: z.iso.datetime(),
  advisories: z.array(advisorySchema),
});

export type NvdAnswer = z.infer<typeof nvdAnswerSchema>;
