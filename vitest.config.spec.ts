/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { globSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import type { ViteUserConfig } from 'vitest/config';

import { parseThresholdsFromConfig } from './scripts/coverage-gate';
import vitestConfig from './vitest.config';

/**
 * The coverage gate has two halves that must agree: the `coverage` block Vitest
 * actually resolves, and the TEXT of this same file that `scripts/coverage-gate.ts`
 * greps for the four thresholds. This spec imports the config as a MODULE — so
 * every assertion below is about the object Vitest really runs with, not a
 * string that happens to look right.
 */
const REPO_ROOT = import.meta.dirname;

type CoverageOptions = NonNullable<NonNullable<ViteUserConfig['test']>['coverage']>;

const resolveCoverage = (): CoverageOptions => {
  const coverage = vitestConfig({ command: 'serve', mode: 'test' }).test?.coverage;

  if (coverage === undefined) {
    throw new Error('vitest.config.ts resolved with no test.coverage block');
  }

  return coverage;
};

const resolveExclude = (): readonly string[] => {
  const { exclude } = resolveCoverage();

  if (exclude === undefined) {
    throw new Error('vitest.config.ts resolved with no coverage.exclude array');
  }

  return exclude;
};

const resolveInclude = (): readonly string[] => {
  const { include } = resolveCoverage();

  if (include === undefined) {
    throw new Error('vitest.config.ts resolved with no coverage.include array');
  }

  return include;
};

/**
 * The set of files the coverage report actually measures: `coverage.include`
 * minus `coverage.exclude`, resolved against the real working tree.
 */
const measuredFiles = (exclude: readonly string[]): readonly string[] =>
  globSync([...resolveInclude()], { cwd: REPO_ROOT, exclude: [...exclude] }).sort();

describe('coverage.thresholds', () => {
  // Exact values, not `toBeGreaterThanOrEqual`. RAISING THE BAR IS MEANT TO FAIL
  // THIS TEST: the number lives in three places — here, in `COVERAGE_METRICS.md`,
  // and in the prose of the docs — and a green suite after a one-sided bump is
  // how those drift apart. Failing here is the reminder to edit the others.
  it('is 95 on all four metrics', () => {
    expect(resolveCoverage().thresholds).toEqual({
      lines: 95,
      functions: 95,
      branches: 95,
      statements: 95,
    });
  });

  // The real invariant. `scripts/coverage-gate.ts` never imports this config; it
  // reads the file as TEXT and regexes the four numbers out of it. A refactor
  // that keeps the object valid but breaks the parse — a nested object, a spread,
  // a shared constant — leaves the gate enforcing whatever it last managed to
  // read. This is the only assertion that runs both halves against each other.
  it('is read identically by the text parser and by Vitest', () => {
    const fromText = parseThresholdsFromConfig(readFileSync(join(REPO_ROOT, 'vitest.config.ts'), 'utf-8'));

    expect(fromText).toEqual(resolveCoverage().thresholds);
  });
});

describe('coverage.include', () => {
  // Load-bearing, and it has been deleted once already (cf1cce4). WITHOUT it the
  // v8 provider reports only the files a test loaded, so an untested module is
  // ABSENT from the report rather than counted as 0% — and every threshold above
  // becomes unfailable. `scripts/coverage-gate-fixture.spec.ts` proves that
  // failure mode end-to-end against a real child `vitest --coverage`.
  it('names the first-party source set', () => {
    expect(resolveInclude()).toEqual(['src/**/*.{ts,tsx}']);
  });
});

describe('coverage.exclude', () => {
  it('has no duplicate entries', () => {
    const exclude = resolveExclude();
    const duplicates = exclude.filter((entry, index) => exclude.indexOf(entry) !== index);

    expect(duplicates).toEqual([]);
  });

  /**
   * Globs that match nothing in the tree today and are kept anyway, because the
   * thing they guard against is a file someone is likely to add tomorrow.
   * Anything NOT listed here has to earn its place by removing a real file.
   */
  const GUARD_GLOBS: ReadonlySet<string> = new Set([
    // `src/**/*.{ts,tsx}` matches a `.d.ts`, and an ambient declaration has no
    // executable statements to cover — it would land in the report as an
    // unfixable 0%.
    '**/*.d.ts',
    // `src/types/**` is where type-only modules go. Same reasoning as above,
    // pre-empted for the directory rather than the extension.
    '**/types/**',
  ]);

  // `coverage.include` is `src/**/*.{ts,tsx}` and Vitest 4's
  // `coverageConfigDefaults.exclude` is `[]`, so nothing is inherited: an entry
  // that cannot match a `.ts`/`.tsx` file under `src/` excludes nothing from
  // anything. Such entries read as protection that isn't there.
  it('contains no entry that neither removes a file nor guards a future one', () => {
    const include = [...resolveInclude()];
    const everySourceFile = globSync(include, { cwd: REPO_ROOT });

    const inert = resolveExclude().filter((entry) => {
      if (GUARD_GLOBS.has(entry)) {
        return false;
      }

      return globSync(include, { cwd: REPO_ROOT, exclude: [entry] }).length === everySourceFile.length;
    });

    expect(inert).toEqual([]);
  });
});

describe('the measured source set', () => {
  // Pinned deliberately. Adding a source file under `src/` puts it here, and a
  // new file with no spec drags the headline number down — that should be a
  // visible edit to this list, made on purpose, not a silent coverage drop
  // discovered in CI.
  it('is exactly the first-party modules with specs', () => {
    expect(measuredFiles(resolveExclude())).toEqual([
      'src/app/api/reports/[id]/route.ts',
      'src/app/api/scans/current/route.ts',
      'src/app/page.tsx',
      'src/components/query-provider.tsx',
      'src/components/recheck-button.tsx',
      'src/components/report-list.tsx',
      'src/components/scan-form.tsx',
      'src/hooks/queries/useCancelScanMutation.ts',
      'src/hooks/queries/useCurrentScanQuery.ts',
      'src/hooks/query-options.ts',
      'src/hooks/use-mobile.ts',
      'src/lib/actions/recheck-report.ts',
      'src/lib/actions/start-scan.ts',
      'src/lib/http-status.ts',
      'src/lib/nvd-api-key.ts',
      'src/lib/query-keys.ts',
      'src/lib/repositories/AdvisoryRepository.ts',
      'src/lib/repositories/NvdAnswerRepository.ts',
      'src/lib/repositories/ReportRepository.ts',
      'src/lib/scanner/browser/browser-identity.ts',
      'src/lib/scanner/browser/browser-session.ts',
      'src/lib/scanner/browser/form-addresses.ts',
      'src/lib/scanner/browser/load-failure.ts',
      'src/lib/scanner/browser/page-source.ts',
      'src/lib/scanner/browser/redirect-cookies.ts',
      'src/lib/scanner/browser/script-examination.ts',
      'src/lib/scanner/browser/script-inspection.ts',
      'src/lib/scanner/checks/code-patterns.ts',
      'src/lib/scanner/checks/content-checks.ts',
      'src/lib/scanner/checks/cookie-checks.ts',
      'src/lib/scanner/checks/header-checks.ts',
      'src/lib/scanner/checks/response-headers.ts',
      'src/lib/scanner/checks/run-checks.ts',
      'src/lib/scanner/checks/secret-patterns.ts',
      'src/lib/scanner/checks/transport-checks.ts',
      'src/lib/scanner/components/detected-components.ts',
      'src/lib/scanner/components/from-self-report.ts',
      'src/lib/scanner/components/from-served-code.ts',
      'src/lib/scanner/components/merge-advisories.ts',
      'src/lib/scanner/components/nvd-names.ts',
      'src/lib/scanner/components/recheck-result.ts',
      'src/lib/scanner/components/version-compare.ts',
      'src/lib/scanner/crawl/page-links.ts',
      'src/lib/scanner/crawl/robots-rules.ts',
      'src/lib/scanner/detect-block.ts',
      'src/lib/scanner/most-serious-first.ts',
      'src/lib/scanner/report/format-scan-time.ts',
      'src/lib/scanner/report/render-nvd.ts',
      'src/lib/scanner/report/render-report.ts',
      'src/lib/scanner/report/render-self-reported.ts',
      'src/lib/scanner/report/report-parts.ts',
      'src/lib/scanner/report/report-styles.ts',
      'src/lib/scanner/test-utils/browser-identity-fixture.ts',
      'src/lib/scanner/test-utils/check-findings.ts',
      'src/lib/scanner/test-utils/fixture-target.ts',
      'src/lib/scanner/test-utils/inspection-fixture.ts',
      'src/lib/scanner/test-utils/installed-browser.ts',
      'src/lib/scanner/test-utils/nvd-lookups.ts',
      'src/lib/scanner/test-utils/observation-fixture.ts',
      'src/lib/scanner/test-utils/opening-browser.ts',
      'src/lib/scanner/test-utils/pattern-samples.ts',
      'src/lib/scanner/test-utils/scan-result-fixture.ts',
      'src/lib/services/ActiveScanService.ts',
      'src/lib/services/NvdService.ts',
      'src/lib/services/ReportService.ts',
      'src/lib/services/ScanService.ts',
      'src/lib/utils.ts',
      'src/lib/validation/active-scan.ts',
      'src/lib/validation/entered-address.ts',
      'src/lib/validation/local-request.ts',
      'src/lib/validation/nvd-response.ts',
      'src/lib/validation/retire-repository.ts',
      'src/lib/validation/scan-result.ts',
      'src/lib/wait-for.ts',
      'src/proxy.ts',
    ]);
  });
});

describe('projects', () => {
  interface ProjectTest {
    name?: unknown;
    include?: string[];
    exclude?: string[];
    testTimeout?: number;
    hookTimeout?: number;
  }

  const resolveProject = (name: string): ProjectTest => {
    const projects = vitestConfig({ command: 'serve', mode: 'test' }).test?.projects ?? [];
    const found = projects
      .map((project): ProjectTest => (typeof project === 'object' && 'test' in project ? (project.test ?? {}) : {}))
      .find((project) => project.name === name);

    if (found === undefined) {
      throw new Error(`vitest.config.ts has no project named ${name}`);
    }

    return found;
  };

  // Specs that drive the real headless browser against a local fixture Target.
  // They are part of `vitest run`, so the gate and the coverage report include
  // them; a project of their own is what lets them have a different timeout.
  it('runs the specs that drive the real headless browser in a project of their own', () => {
    expect(resolveProject('browser').include).toEqual(['**/*.browser.spec.ts']);
  });

  it('gives each of them, and their setup, longer than a unit test gets', () => {
    const { testTimeout, hookTimeout } = resolveProject('browser');

    expect({ testTimeout, hookTimeout }).toEqual({ testTimeout: 30_000, hookTimeout: 30_000 });
  });

  // `**/*.spec.ts` matches `*.browser.spec.ts` too. Without the exclusion every
  // browser spec would run twice, once of them with a unit test's five seconds.
  it('keeps them out of the node project', () => {
    expect(resolveProject('node').exclude).toContain('**/*.browser.spec.ts');
  });
});
