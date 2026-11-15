import 'server-only';

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import * as path from 'node:path';

import type { Advisory } from '@/lib/scanner/types/AdvisorySet';
import type { ServerAdvisoryLookup, ServerLookup } from '@/lib/scanner/types/ServerLookup';
import { SEVERITIES } from '@/lib/scanner/types/Severity';
import { type NvdCacheEntry, nvdCacheEntrySchema, nvdResponseSchema } from '@/lib/validation/nvd-response';

/**
 * Looks up, in the NVD, the Advisories published for a product and version a
 * Target announced (ADR 0004). Only that product and version are sent; the
 * Target's address never is. Answers are kept in a local, git-ignored folder.
 */

export const NVD_CACHE_DIRECTORY = path.join(process.cwd(), 'data', 'advisories', 'nvd-cache');

const NVD_CVE_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
/** NVD's own recommendation, which also keeps well inside 5 requests per 30 seconds without a key. */
const PAUSE_BETWEEN_REQUESTS_MS = 6000;
const REQUEST_TIMEOUT_MS = 30_000;
const CACHE_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;
/** An application CPE with a plain version and nothing else specified. Nothing else is ever sent. */
const PLAIN_APPLICATION_CPE = /^cpe:2\.3:a:[a-z0-9_.-]+:[a-z0-9_.-]+:[a-z0-9.]+(?::\*){7}$/;

export interface NvdServiceOptions {
  cacheDirectory?: string;
  /** Sent in the `apiKey` header when present. A lookup must work without one. */
  apiKey?: string;
  fetch?: typeof fetch;
  pause?: (milliseconds: number) => Promise<void>;
  now?: () => Date;
}

export interface NvdService {
  lookup: ServerAdvisoryLookup;
}

const UNAVAILABLE: ServerLookup = { status: 'unavailable' };

const waitFor = (milliseconds: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, milliseconds);
  });

/** Advisories known to be exploited in the wild come first; the rest follow by Severity. */
const exploitedThenSerious = (first: Advisory, second: Advisory): number =>
  Number(second.knownExploitedSince !== undefined) - Number(first.knownExploitedSince !== undefined) ||
  SEVERITIES.indexOf(first.severity) - SEVERITIES.indexOf(second.severity);

const cacheFileFor = (cacheDirectory: string, cpeName: string): string =>
  path.join(cacheDirectory, `${cpeName.replaceAll(':', '_').replaceAll('*', '-')}.json`);

const readCache = async (cacheFile: string): Promise<NvdCacheEntry | null> => {
  try {
    return nvdCacheEntrySchema.parse(JSON.parse(await readFile(cacheFile, 'utf8')));
  } catch {
    // Missing, damaged or written by an older version: the same as having no copy.
    return null;
  }
};

const toLookup = ({ advisories, lookedUpAt }: NvdCacheEntry): ServerLookup => ({
  status: 'found',
  advisories,
  lookedUpAt,
});

export const createNvdService = ({
  cacheDirectory = NVD_CACHE_DIRECTORY,
  apiKey,
  fetch: request = fetch,
  pause = waitFor,
  now = () => new Date(),
}: NvdServiceOptions = {}): NvdService => {
  let hasAsked = false;

  const askNvd = async (cpeName: string): Promise<NvdCacheEntry | null> => {
    if (hasAsked) {
      await pause(PAUSE_BETWEEN_REQUESTS_MS);
    }

    hasAsked = true;

    try {
      const response = await request(`${NVD_CVE_API}?cpeName=${encodeURIComponent(cpeName)}&isVulnerable`, {
        headers: apiKey === undefined ? {} : { apiKey },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });

      if (!response.ok) {
        return null;
      }

      const { vulnerabilities } = nvdResponseSchema.parse(await response.json());

      return { cpeName, lookedUpAt: now().toISOString(), advisories: vulnerabilities.toSorted(exploitedThenSerious) };
    } catch {
      // NVD is sometimes unavailable. That must end as a line in the Coverage Statement, not a failed scan.
      return null;
    }
  };

  return {
    lookup: async (cpeName) => {
      if (!PLAIN_APPLICATION_CPE.test(cpeName)) {
        return UNAVAILABLE;
      }

      const cacheFile = cacheFileFor(cacheDirectory, cpeName);
      const cached = await readCache(cacheFile);
      const isFresh = cached !== null && now().getTime() - new Date(cached.lookedUpAt).getTime() < CACHE_LIFETIME_MS;

      if (cached !== null && isFresh) {
        return toLookup(cached);
      }

      const asked = await askNvd(cpeName);

      if (asked !== null) {
        await mkdir(cacheDirectory, { recursive: true });
        await writeFile(cacheFile, JSON.stringify(asked, null, 2), 'utf8');

        return toLookup(asked);
      }

      // An old answer, shown with its own date, is better than none.
      return cached === null ? UNAVAILABLE : toLookup(cached);
    },
  };
};
