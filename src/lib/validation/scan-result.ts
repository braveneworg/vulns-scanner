import { z } from 'zod';

import { CHECK_AREAS } from '@/lib/scanner/types/Check';
import { CONFIDENCES } from '@/lib/scanner/types/Confidence';
import type { ComponentNvdLookup, DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { ComponentFinding, Finding } from '@/lib/scanner/types/Finding';
import { IDENTIFICATIONS } from '@/lib/scanner/types/Identification';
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
  // Absent from results saved before a Finding recorded how its component was identified.
  identifiedFrom: z.enum(IDENTIFICATIONS).optional(),
  distribution: z.string().optional(),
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
 * How results were saved before software a Target announced became a Detected
 * Component: a list of its own, with only a word for what the NVD had said.
 * It is read so that those results still open, and never written.
 */
const earlierServerSoftwareSchema = z.object({
  product: z.string(),
  version: z.string(),
  distribution: z.string().nullable(),
  lookup: z.enum(['advisories', 'none', 'unavailable', 'not-known']),
  lookedUpAt: z.string().nullable(),
});

type EarlierServerSoftware = z.infer<typeof earlierServerSoftwareSchema>;
type SavedFinding = z.infer<typeof findingSchema>;
type SavedComponentFinding = Extract<SavedFinding, { kind: 'component' }>;

const isSameSoftware =
  ({ product, version }: EarlierServerSoftware) =>
  (finding: SavedFinding): finding is SavedComponentFinding =>
    finding.kind === 'component' && finding.component === product && finding.version === version;

/**
 * What the NVD had answered about earlier-saved server software, as a
 * component carries it. The Advisories were kept only on its Finding.
 */
const earlierNvdAnswer = (
  { lookup, lookedUpAt }: EarlierServerSoftware,
  finding: SavedComponentFinding | undefined
): ComponentNvdLookup => {
  if (lookup === 'not-known') {
    return { status: 'not-known' };
  }

  return lookup === 'unavailable' || lookedUpAt === null
    ? { status: 'unavailable' }
    : { status: 'found', advisories: finding?.advisories ?? [], lookedUpAt };
};

/**
 * Earlier-saved server software as the Detected Component it is. Where it was
 * seen was kept only on its Finding, so software no Advisory covered comes
 * back with no sightings.
 */
const toDetectedComponent = (software: EarlierServerSoftware, findings: SavedFinding[]): DetectedComponent => {
  const finding = findings.find(isSameSoftware(software));

  return {
    name: software.product,
    version: software.version,
    identifiedFrom: 'self-report',
    ...(software.distribution === null ? {} : { distribution: software.distribution }),
    sightings: finding?.sightings ?? [],
    nvd: earlierNvdAnswer(software, finding),
  };
};

/**
 * A Finding with how its component was identified. A result saved before that
 * was recorded could only tell the two apart by Confidence, and this is the
 * one place that still reads it that way.
 */
const withIdentification = (finding: SavedFinding, earlier: EarlierServerSoftware[]): Finding => {
  if (finding.kind === 'weakness') {
    return finding;
  }

  const identifiedFrom =
    finding.identifiedFrom ?? (finding.confidence === 'Unconfirmed' ? 'self-report' : 'served-code');
  const distribution =
    finding.distribution ?? earlier.find((software) => isSameSoftware(software)(finding))?.distribution ?? undefined;
  const { distribution: _saved, ...rest } = finding;
  const component: ComponentFinding = { ...rest, identifiedFrom };

  return distribution === undefined ? component : { ...component, distribution };
};

/**
 * A saved scan result read back from disk is external input: the file may have
 * been edited, truncated or written by an older version. A result in an
 * earlier shape is turned into today's as it is read.
 */
export const scanResultSchema: z.ZodType<ScanResult, unknown> = z
  .object({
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
    // Only in results saved before announced software became a Detected Component.
    serverSoftware: z.array(earlierServerSoftwareSchema).default([]),
    detectedComponents: z.array(
      z.object({
        name: z.string(),
        version: z.string(),
        // Absent from results saved when every component here had been identified from served code.
        identifiedFrom: z.enum(IDENTIFICATIONS).default('served-code'),
        distribution: z.string().optional(),
        sightings: sightingsSchema,
        // Absent from results saved before components were looked up in the NVD.
        nvd: componentNvdLookupSchema.optional(),
      })
    ),
    checksPerformed: z.array(z.string()),
  })
  .transform(({ serverSoftware, findings, detectedComponents, ...result }): ScanResult => ({
    ...result,
    findings: findings.map((finding) => withIdentification(finding, serverSoftware)),
    detectedComponents: [
      ...detectedComponents,
      ...serverSoftware.map((software) => toDetectedComponent(software, findings)),
    ],
  }));
