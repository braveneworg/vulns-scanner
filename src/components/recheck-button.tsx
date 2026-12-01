/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

'use client';

import { useState, useTransition } from 'react';

import { RefreshCwIcon } from 'lucide-react';

import { Button } from '@/components/ui/button';
import { recheckReport } from '@/lib/actions/recheck-report';
import { formatScanDate } from '@/lib/scanner/report/format-scan-time';

const REQUEST_FAILED = 'The Report could not be re-checked. Try again.';

interface RecheckButtonProps {
  reportId: string;
  /** What the Report is listed as, so the button can say which Report it acts on. */
  reportName: string;
}

type RecheckOutcome = { kind: 'done'; advisoriesAsOf: string } | { kind: 'failed'; error: string } | null;

/**
 * Matches one saved Report against the current Advisory data. The Target is
 * not visited again; the list refreshes itself when the Report has changed.
 */
export const RecheckButton = ({ reportId, reportName }: RecheckButtonProps) => {
  const [isRechecking, startTransition] = useTransition();
  const [outcome, setOutcome] = useState<RecheckOutcome>(null);

  const recheck = (): void => {
    setOutcome(null);

    startTransition(async () => {
      try {
        const result = await recheckReport({ reportId });

        setOutcome(
          result.success
            ? { kind: 'done', advisoriesAsOf: result.data.advisoriesAsOf }
            : { kind: 'failed', error: result.error }
        );
      } catch {
        setOutcome({ kind: 'failed', error: REQUEST_FAILED });
      }
    });
  };

  return (
    <div className="flex flex-col items-start gap-1 sm:items-end">
      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={isRechecking}
        aria-label={`Re-check Advisories for ${reportName}`}
        onClick={recheck}
      >
        <RefreshCwIcon aria-hidden="true" />
        {isRechecking ? 'Re-checking…' : 'Re-check'}
      </Button>
      {outcome?.kind === 'done' && (
        <output className="text-muted-foreground text-xs">
          Re-checked against Advisories as of {formatScanDate(outcome.advisoriesAsOf)}.
        </output>
      )}
      {outcome?.kind === 'failed' && (
        <p role="alert" className="text-destructive text-xs">
          {outcome.error}
        </p>
      )}
    </div>
  );
};
