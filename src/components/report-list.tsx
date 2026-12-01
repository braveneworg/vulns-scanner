/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { FileSearchIcon } from 'lucide-react';

import { RecheckButton } from '@/components/recheck-button';
import { Badge } from '@/components/ui/badge';
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty';
import type { ReportSummary } from '@/lib/repositories/ReportRepository';
import { formatScanTime } from '@/lib/scanner/report/format-scan-time';
import { STOPPED_EARLY } from '@/lib/scanner/types/Outcome';

interface ReportListProps {
  /** Shown in the order given; the repository returns newest first. */
  reports: ReportSummary[];
}

const ReportResult = ({ outcome, findingCount }: Pick<ReportSummary, 'outcome' | 'findingCount'>) => {
  if (STOPPED_EARLY.includes(outcome)) {
    return <Badge variant="destructive">{outcome}</Badge>;
  }

  return (
    <>
      <Badge variant="secondary">
        {findingCount} {findingCount === 1 ? 'Finding' : 'Findings'}
      </Badge>
      {outcome === 'Cut Short' && <Badge variant="outline">Cut Short</Badge>}
    </>
  );
};

export const ReportList = ({ reports }: ReportListProps) => {
  if (reports.length === 0) {
    return (
      <Empty className="border border-dashed">
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <FileSearchIcon aria-hidden="true" />
          </EmptyMedia>
          <EmptyTitle>No Reports yet</EmptyTitle>
          <EmptyDescription>Scan a web address and its Report is saved here.</EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  return (
    <ul className="divide-border divide-y rounded-lg border">
      {reports.map(({ id, target, enteredAddress, startedAt, outcome, findingCount }) => (
        <li key={id} className="flex flex-col gap-2 p-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex min-w-0 flex-col gap-0.5">
            <a
              href={`/api/reports/${id}`}
              className="truncate font-mono text-sm font-medium underline-offset-4 hover:underline"
            >
              {target ?? enteredAddress}
            </a>
            <time dateTime={startedAt} className="text-muted-foreground text-xs">
              {formatScanTime(startedAt)}
            </time>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <ReportResult outcome={outcome} findingCount={findingCount} />
            {/* An Unreachable scan detected nothing, so there is nothing to look up again. */}
            {outcome !== 'Unreachable' && <RecheckButton reportId={id} reportName={target ?? enteredAddress} />}
          </div>
        </li>
      ))}
    </ul>
  );
};
