/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

'use client';

import { useId, useState, useTransition } from 'react';

import { zodResolver } from '@hookform/resolvers/zod';
import { useForm } from 'react-hook-form';

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { Spinner } from '@/components/ui/spinner';
import { useCancelScanMutation } from '@/hooks/queries/useCancelScanMutation';
import { useCurrentScanQuery } from '@/hooks/queries/useCurrentScanQuery';
import { startScan } from '@/lib/actions/start-scan';
import { scanFormSchema, type ScanFormValues } from '@/lib/validation/entered-address';

const REQUEST_FAILED = 'The scan could not be started. Try again.';

const openInThisTab = (reportAddress: string): void => {
  globalThis.location.assign(reportAddress);
};

interface ScanFormProps {
  /** Called with the saved Report's address when a scan finishes. Opens it in this tab by default. */
  onReportReady?: (reportAddress: string) => void;
}

export const ScanForm = ({ onReportReady = openInThisTab }: ScanFormProps) => {
  const fieldId = useId();
  const [isScanning, startTransition] = useTransition();
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanNotice, setScanNotice] = useState<string | null>(null);
  const [scanningAddress, setScanningAddress] = useState('');
  // Progress is only asked for while a scan runs.
  const { data: currentScan } = useCurrentScanQuery({ enabled: isScanning });
  const { mutate: cancelScan, isPending: isCancelling } = useCancelScanMutation();
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<ScanFormValues>({ resolver: zodResolver(scanFormSchema), defaultValues: { enteredAddress: '' } });
  const fieldError = errors.enteredAddress;

  const scan = ({ enteredAddress }: ScanFormValues): void => {
    setScanError(null);
    setScanNotice(null);
    setScanningAddress(enteredAddress.trim());

    startTransition(async () => {
      try {
        const result = await startScan({ enteredAddress });

        if (result.success) {
          onReportReady(`/api/reports/${result.data.reportId}`);
        } else if (result.reason === 'cancelled') {
          setScanNotice(result.error);
        } else {
          setScanError(result.error);
        }
      } catch {
        setScanError(REQUEST_FAILED);
      }
    });
  };

  return (
    <form onSubmit={handleSubmit(scan)} noValidate className="flex flex-col gap-4">
      <Field data-invalid={fieldError !== undefined}>
        <FieldLabel htmlFor={fieldId}>Web address</FieldLabel>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input
            id={fieldId}
            type="text"
            inputMode="url"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            placeholder="example.com"
            aria-invalid={fieldError !== undefined}
            aria-describedby={`${fieldId}-description`}
            aria-errormessage={fieldError === undefined ? undefined : `${fieldId}-error`}
            className="font-mono"
            {...register('enteredAddress')}
          />
          <Button type="submit" disabled={isScanning} className="sm:w-32">
            {isScanning ? 'Scanning…' : 'Scan'}
          </Button>
        </div>
        <FieldDescription id={`${fieldId}-description`}>
          No need to type https:// — it is tried first, then http://.
        </FieldDescription>
        <FieldError id={`${fieldId}-error`} errors={[fieldError]} />
      </Field>

      {isScanning && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <output className="text-muted-foreground flex items-center gap-2 text-sm">
            <Spinner role="presentation" aria-hidden="true" aria-label={undefined} />
            <span>
              Scanning {scanningAddress}.{' '}
              {currentScan != null && (
                <>
                  {currentScan.scannedPages} of up to {currentScan.pageBudget} pages scanned.{' '}
                </>
              )}
              The Report opens when it finishes.
            </span>
          </output>
          <Button type="button" variant="outline" size="sm" disabled={isCancelling} onClick={() => cancelScan()}>
            Cancel
          </Button>
        </div>
      )}

      {scanNotice !== null && !isScanning && <output className="text-muted-foreground text-sm">{scanNotice}</output>}

      {scanError !== null && !isScanning && (
        <Alert variant="destructive">
          <AlertTitle>The scan did not run</AlertTitle>
          <AlertDescription>{scanError}</AlertDescription>
        </Alert>
      )}
    </form>
  );
};
