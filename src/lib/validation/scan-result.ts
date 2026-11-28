import { z } from 'zod';

import { CHECK_AREAS } from '@/lib/scanner/types/Check';
import { CONFIDENCES } from '@/lib/scanner/types/Confidence';
import { OUTCOMES } from '@/lib/scanner/types/Outcome';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';
import { SEVERITIES } from '@/lib/scanner/types/Severity';

/** A Report id: when the scan started, then a host made safe for a file name. It can never hold a path separator. */
export const reportIdSchema = z.string().regex(/^\d{8}T\d{9}Z-[a-z0-9.-]{1,80}$/);

/** What the re-check Server Action is called with. */
export const recheckReportInputSchema = z.object({ reportId: reportIdSchema });

const sightingsSchema = z.array(z.object({ pageAddress: z.string(), evidence: z.array(z.string()) }));

const weaknessSchema = z.object({
  kind: z.literal('weakness'),
  checkId: z.string(),
  area: z.enum(CHECK_AREAS),
  title: z.string(),
  severity: z.enum(SEVERITIES),
  confidence: z.enum(CONFIDENCES),
  explanation: z.string(),
  remediation: z.string(),
  sightings: sightingsSchema,
});

/** What an Advisory says when its source published no summary. */
export const NO_ADVISORY_SUMMARY = 'No summary was published for this Advisory.';

export const advisorySchema = z.object({
  summary: z.string(),
  severity: z.enum(SEVERITIES),
  identifiers: z.array(z.string()),
  references: z.array(z.string()),
  range: z.object({ atOrAbove: z.string().optional(), below: z.string() }).nullable(),
  knownExploitedSince: z.string().optional(),
});

const componentSchema = z.object({
  kind: z.literal('component'),
  component: z.string(),
  version: z.string(),
  severity: z.enum(SEVERITIES),
  confidence: z.enum(CONFIDENCES),
  advisories: z.array(advisorySchema),
  sightings: sightingsSchema,
});

/** What the NVD listed for a Detected Component when the scan asked. */
const componentNvdLookupSchema = z.discriminatedUnion('status', [
  z.object({ status: z.literal('found'), advisories: z.array(advisorySchema), lookedUpAt: z.iso.datetime() }),
  z.object({ status: z.literal('unavailable') }),
  z.object({ status: z.literal('not-known') }),
]);

const findingSchema = z.discriminatedUnion('kind', [weaknessSchema, componentSchema]);

/**
 * A saved scan result read back from disk is external input: the file may have
 * been edited, truncated or written by an older version.
 */
export const scanResultSchema: z.ZodType<ScanResult> = z.object({
  enteredAddress: z.string(),
  target: z.string().nullable(),
  outcome: z.enum(OUTCOMES),
  outcomeDetail: z.string().nullable(),
  startedAt: z.iso.datetime(),
  finishedAt: z.iso.datetime(),
  scannedPages: z.array(z.object({ address: z.string() })),
  findings: z.array(findingSchema),
  pageBudget: z.number().int().positive(),
  pagesAskedToAvoid: z.number().int().nonnegative(),
  // Absent from results saved before it was counted.
  pagesNotLoaded: z.number().int().nonnegative().default(0),
  robotsFile: z.enum(['found', 'missing', 'unavailable', 'not-read']),
  advisorySource: z.string().nullable(),
  advisoriesAsOf: z.string().nullable(),
  advisoriesRecheckedAt: z.string().nullable(),
  unexaminedScriptCount: z.number().int().nonnegative(),
  serverSoftware: z.array(
    z.object({
      product: z.string(),
      version: z.string(),
      distribution: z.string().nullable(),
      lookup: z.enum(['advisories', 'none', 'unavailable', 'not-known']),
      lookedUpAt: z.string().nullable(),
    })
  ),
  detectedComponents: z.array(
    z.object({
      name: z.string(),
      version: z.string(),
      sightings: sightingsSchema,
      // Absent from results saved before components were looked up in the NVD.
      nvd: componentNvdLookupSchema.optional(),
    })
  ),
  checksPerformed: z.array(z.string()),
});
