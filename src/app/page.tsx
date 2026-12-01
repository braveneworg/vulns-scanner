/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { ReportList } from '@/components/report-list';
import { ScanForm } from '@/components/scan-form';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { createReportRepository, type ReportSummary } from '@/lib/repositories/ReportRepository';

// Past Reports are read from the reports folder on every request.
export const dynamic = 'force-dynamic';

const readReports = async (): Promise<ReportSummary[] | null> => {
  try {
    return await createReportRepository().list();
  } catch {
    return null;
  }
};

export default async function Home() {
  const reports = await readReports();

  return (
    <main className="mx-auto flex w-full max-w-2xl flex-1 flex-col gap-10 px-4 py-10 sm:py-16">
      <header className="flex flex-col gap-2">
        <h1 className="text-2xl font-semibold tracking-tight">Site vulnerability scanner</h1>
        <p className="text-muted-foreground text-sm">
          A scan only requests what an ordinary visitor’s browser would, and reports the weaknesses it can see from the
          outside. It never attacks the Target, guesses paths or works around bot protection.
        </p>
      </header>

      <section aria-label="Start a scan">
        <ScanForm />
      </section>

      <section aria-labelledby="past-reports" className="flex flex-col gap-3">
        <h2 id="past-reports" className="text-base font-medium">
          Past Reports
        </h2>
        {reports === null ? (
          <Alert variant="destructive">
            <AlertDescription>Past Reports could not be read.</AlertDescription>
          </Alert>
        ) : (
          <ReportList reports={reports} />
        )}
      </section>
    </main>
  );
}
