/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

import { createReportRepository, type ReportRepository } from '@/lib/repositories/ReportRepository';
import { renderReport } from '@/lib/scanner/report/render-report';
import { nvdCannotBeAsked, nvdListing } from '@/lib/scanner/test-utils/nvd-lookups';
import { buildScanResult } from '@/lib/scanner/test-utils/scan-result-fixture';
import type { Advisory, AdvisorySet } from '@/lib/scanner/types/AdvisorySet';
import type { NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';
import type { ScanResult } from '@/lib/scanner/types/ScanResult';

import { createReportService, type ReportService } from './ReportService';

/**
 * The Report service against real files in a temp directory, with the Advisory
 * data written out here and a stand-in for the NVD. No module is mocked: what
 * it saves is read back the way the app reads it.
 */

const JQUERY_CPE = 'cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*';
const RECHECKED_AT = new Date('2027-03-02T09:30:00.000Z');
const LOOKED_UP_AT = '2027-03-02T09:29:58.000Z';

const nvdEntry = (id: string): Advisory => ({
  summary: `Description of ${id}.`,
  severity: 'Critical',
  identifiers: [id],
  references: [`https://nvd.nist.gov/vuln/detail/${id}`],
  range: null,
});

/** The Retire.js data as it is at the re-check: it now names an Advisory for the jQuery the scan detected. */
const ADVISORIES: AdvisorySet = {
  sourceName: 'Retire.js repository',
  asOf: '2027-03-01T00:00:00Z',
  libraries: [
    {
      name: 'jquery',
      signatures: { addressPatterns: [], fileNamePatterns: [], runtimeExpressions: [], contentPatterns: [] },
      advisories: [
        { summary: 'XSS', severity: 'High', identifiers: ['CVE-2027-0001'], references: [], range: { below: '3.5.0' } },
      ],
    },
  ],
};

/** A scan that found jQuery 3.4.1 at a time when no Advisory covered it. */
const scanned = buildScanResult();

describe('ReportService', () => {
  let directory: string;
  let reports: ReportRepository;

  const service = (lookUp: NvdAdvisoryLookup = nvdListing(LOOKED_UP_AT)()): ReportService =>
    createReportService({
      reports,
      loadAdvisories: () => Promise.resolve(ADVISORIES),
      lookUp,
      now: () => RECHECKED_AT,
    });

  beforeEach(async () => {
    directory = await mkdtemp(path.join(tmpdir(), 'report-service-'));
    reports = createReportRepository(directory);
  });

  afterEach(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  describe('saving a scan’s Report', () => {
    it('saves the result so that it reads back as it was', async () => {
      const id = await service().save(scanned);

      await expect(reports.readResult(id)).resolves.toEqual(scanned);
    });

    // The caller hands over a result only. It cannot hand over a Report that says something else.
    it('saves beside it the Report rendered from that result', async () => {
      const id = await service().save(scanned);

      await expect(reports.readHtml(id)).resolves.toBe(renderReport(scanned));
    });

    it('answers with the id the Report is then listed under', async () => {
      const id = await service().save(scanned);

      await expect(reports.list()).resolves.toMatchObject([{ id, enteredAddress: 'example.com' }]);
    });
  });

  describe('re-checking a saved Report', () => {
    let id: string;

    beforeEach(async () => {
      id = await service().save(scanned);
    });

    it('says how current the Advisory data it was re-checked against is', async () => {
      await expect(service().recheck(id)).resolves.toEqual({ advisoriesAsOf: '2027-03-01T00:00:00Z' });
    });

    it('saves the re-checked result under the same id, with when it was re-checked', async () => {
      await service().recheck(id);

      await expect(reports.readResult(id)).resolves.toMatchObject({
        advisoriesRecheckedAt: '2027-03-02T09:30:00.000Z',
        advisoriesAsOf: '2027-03-01T00:00:00Z',
        findings: [{ kind: 'component', component: 'jquery', advisories: [{ identifiers: ['CVE-2027-0001'] }] }],
      });
    });

    it('replaces the Report with the rendering of the re-checked result, so the two still agree', async () => {
      await service().recheck(id);
      const rendered = await reports.readResult(id).then((rechecked) => rechecked && renderReport(rechecked));

      await expect(reports.readHtml(id)).resolves.toBe(rendered);
    });

    it('shows in the Report what the re-check found', async () => {
      await service().recheck(id);

      await expect(reports.readHtml(id)).resolves.toContain('CVE-2027-0001');
    });

    it('leaves one Report where there was one', async () => {
      await service().recheck(id);

      await expect(reports.list()).resolves.toHaveLength(1);
    });

    describe('asking the NVD again', () => {
      it('asks about each Detected Component the scan saved', async () => {
        const lookUp = vi.fn<NvdAdvisoryLookup>(nvdCannotBeAsked);

        await service(lookUp).recheck(id);

        expect(lookUp.mock.calls.map(([cpeName]) => cpeName)).toEqual([JQUERY_CPE]);
      });

      // A re-check is for what was published since the scan, so an answer kept from last week will not do.
      it('asks afresh rather than accept an answer the lookup has kept', async () => {
        const lookUp = vi.fn<NvdAdvisoryLookup>(nvdCannotBeAsked);

        await service(lookUp).recheck(id);

        expect(lookUp.mock.calls.map(([, options]) => options)).toEqual([{ afresh: true }]);
      });

      it('adds an Advisory the NVD has listed since the scan, to the result and to its Report', async () => {
        await service(nvdListing(LOOKED_UP_AT)(nvdEntry('CVE-2027-0002'))).recheck(id);
        const rechecked = await reports.readResult(id);

        expect([
          rechecked?.findings.flatMap((finding) => (finding.kind === 'component' ? finding.advisories : [])),
          await reports.readHtml(id),
        ]).toEqual([
          [
            expect.objectContaining({ identifiers: ['CVE-2027-0002'] }),
            expect.objectContaining({ identifiers: ['CVE-2027-0001'] }),
          ],
          expect.stringContaining('CVE-2027-0002'),
        ]);
      });

      it('keeps what the NVD listed at the scan when it cannot be asked now', async () => {
        const atScan = {
          status: 'found' as const,
          advisories: [nvdEntry('CVE-2026-0001')],
          lookedUpAt: scanned.finishedAt,
        };
        const lookedUp: ScanResult = {
          ...scanned,
          startedAt: '2026-11-15T10:00:00.123Z',
          detectedComponents: [
            { name: 'jquery', version: '3.4.1', identifiedFrom: 'served-code', sightings: [], nvd: atScan },
          ],
        };
        const savedId = await service().save(lookedUp);

        await service(nvdCannotBeAsked).recheck(savedId);

        await expect(reports.readResult(savedId)).resolves.toMatchObject({ detectedComponents: [{ nvd: atScan }] });
      });
    });

    describe('when it cannot be done', () => {
      it('answers null for a Report that is not there, and writes nothing', async () => {
        const result = await service().recheck('20200101T000000000Z-nowhere.example');

        expect([result, (await reports.list()).length]).toEqual([null, 1]);
      });

      it('asks the NVD nothing about a Report that is not there', async () => {
        const lookUp = vi.fn<NvdAdvisoryLookup>(nvdCannotBeAsked);

        await service(lookUp).recheck('20200101T000000000Z-nowhere.example');

        expect(lookUp).not.toHaveBeenCalled();
      });

      it('answers null for an id that is not a Report id at all', async () => {
        await expect(service().recheck('../secret')).resolves.toBeNull();
      });

      it('answers null for a Report whose saved result can no longer be read, and leaves it alone', async () => {
        const damaged = { ...scanned, outcome: 'Nonsense' } as unknown as ScanResult;

        await reports.replace(id, damaged, 'the Report as it was');

        expect([await service().recheck(id), await reports.readHtml(id)]).toEqual([null, 'the Report as it was']);
      });

      describe('because the Advisory data cannot be read', () => {
        const failing = (): ReportService =>
          createReportService({
            reports,
            loadAdvisories: () => Promise.reject(new Error('The Retire.js advisory data could not be read.')),
            lookUp: nvdCannotBeAsked,
            now: () => RECHECKED_AT,
          });

        it('rejects', async () => {
          await expect(failing().recheck(id)).rejects.toThrow('could not be read');
        });

        it('leaves the saved result and its Report as they were', async () => {
          const before = [await reports.readResult(id), await reports.readHtml(id)];

          await failing()
            .recheck(id)
            .catch(() => null);

          expect([await reports.readResult(id), await reports.readHtml(id)]).toEqual(before);
        });
      });

      it('rejects when the re-checked Report cannot be written', async () => {
        const unwritable = createReportService({
          reports: { ...reports, replace: () => Promise.reject(new Error('EACCES: permission denied')) },
          loadAdvisories: () => Promise.resolve(ADVISORIES),
          lookUp: nvdCannotBeAsked,
          now: () => RECHECKED_AT,
        });

        await expect(unwritable.recheck(id)).rejects.toThrow('EACCES');
      });
    });
  });
});
