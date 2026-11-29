import 'server-only';

import { createNvdAnswerRepository, type NvdAnswerRepository } from '@/lib/repositories/NvdAnswerRepository';
import { compareExploitedThenSeverity } from '@/lib/scanner/most-serious-first';
import { LOOKUP_UNAVAILABLE, type NvdAdvisoryLookup, type NvdLookup } from '@/lib/scanner/types/NvdLookup';
import { type NvdCacheEntry, nvdResponseSchema } from '@/lib/validation/nvd-response';
import { waitFor } from '@/lib/wait-for';

/**
 * Looks up, in the NVD, the Advisories published for a product and version:
 * server software a Target announced (ADR 0004), or a component the scan read
 * from the code it served. Only that product and version are sent; the
 * Target's address never is. Answers are kept in a local, git-ignored folder.
 */

const NVD_CVE_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
/** NVD's own recommendation, which also keeps well inside 5 requests per 30 seconds without a key. */
const PAUSE_BETWEEN_REQUESTS_MS = 6000;
const REQUEST_TIMEOUT_MS = 30_000;
const CACHE_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;
/** An application CPE with a plain version and nothing else specified. Nothing else is ever sent. */
const PLAIN_APPLICATION_CPE = /^cpe:2\.3:a:[a-z0-9_.-]+:[a-z0-9_.-]+:[a-z0-9.]+(?::\*){7}$/;

export interface NvdServiceOptions {
  /** Where answers are kept between lookups. */
  answers?: NvdAnswerRepository;
  /** Sent in the `apiKey` header when present. A lookup must work without one. */
  apiKey?: string;
  /**
   * Asks NVD even when the local copy is recent, as a re-check does so that it
   * finds what was published since. The local copy is still kept, and answers
   * when NVD cannot be reached.
   */
  alwaysAsk?: boolean;
  fetch?: typeof fetch;
  pause?: (milliseconds: number) => Promise<void>;
  now?: () => Date;
}

export interface NvdService {
  lookup: NvdAdvisoryLookup;
}

/**
 * The pace is the NVD's, not any one caller's: every scan and every re-check
 * makes a service of its own, and all of them share the limit. So when the
 * last request went out, and who is waiting to send the next, are kept once
 * for the whole process. They are on `globalThis` because the Server Actions
 * that start a scan and a re-check may be bundled apart, and a module-level
 * variable would give each bundle its own pace.
 */
interface NvdPace {
  /** When the last request was sent, in milliseconds, or null when none has been. */
  lastSentAt: number | null;
  /** Settles when everyone already waiting to send has had their turn. */
  line: Promise<void>;
}

const store = globalThis as typeof globalThis & { vulnsScannerNvdPace?: NvdPace };

const sharedPace = (): NvdPace => {
  store.vulnsScannerNvdPace ??= { lastSentAt: null, line: Promise.resolve() };

  return store.vulnsScannerNvdPace;
};

const toLookup = ({ advisories, lookedUpAt }: NvdCacheEntry): NvdLookup => ({
  status: 'found',
  advisories,
  lookedUpAt,
});

export const createNvdService = ({
  answers = createNvdAnswerRepository(),
  apiKey,
  alwaysAsk = false,
  fetch: request = fetch,
  pause = waitFor,
  now = () => new Date(),
}: NvdServiceOptions = {}): NvdService => {
  /**
   * Waits until a request may be sent: behind whoever was already waiting,
   * then for what is left of the pause since the last request. The request
   * counts as sent from the moment this returns, whatever becomes of it.
   */
  const waitForTurn = async (): Promise<void> => {
    const pace = sharedPace();
    const ahead = pace.line;
    const turn = Promise.withResolvers<void>();

    pace.line = ahead.then(() => turn.promise);

    try {
      await ahead;

      const remaining = pace.lastSentAt === null ? 0 : pace.lastSentAt + PAUSE_BETWEEN_REQUESTS_MS - now().getTime();

      if (remaining > 0) {
        await pause(remaining);
      }

      pace.lastSentAt = now().getTime();
    } finally {
      turn.resolve();
    }
  };

  const askNvd = async (cpeName: string): Promise<NvdCacheEntry | null> => {
    await waitForTurn();

    try {
      const response = await request(`${NVD_CVE_API}?cpeName=${encodeURIComponent(cpeName)}&isVulnerable`, {
        headers: apiKey === undefined ? {} : { apiKey },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });

      if (!response.ok) {
        return null;
      }

      const { vulnerabilities } = nvdResponseSchema.parse(await response.json());

      return {
        cpeName,
        lookedUpAt: now().toISOString(),
        advisories: vulnerabilities.toSorted(compareExploitedThenSeverity),
      };
    } catch {
      // NVD is sometimes unavailable. That must end as a line in the Coverage Statement, not a failed scan.
      return null;
    }
  };

  return {
    lookup: async (cpeName) => {
      if (!PLAIN_APPLICATION_CPE.test(cpeName)) {
        return LOOKUP_UNAVAILABLE;
      }

      const cached = await answers.read(cpeName);
      const isFresh = cached !== null && now().getTime() - new Date(cached.lookedUpAt).getTime() < CACHE_LIFETIME_MS;

      if (cached !== null && isFresh && !alwaysAsk) {
        return toLookup(cached);
      }

      const asked = await askNvd(cpeName);

      if (asked !== null) {
        await answers.save(asked);

        return toLookup(asked);
      }

      // An old answer, shown with its own date, is better than none.
      return cached === null ? LOOKUP_UNAVAILABLE : toLookup(cached);
    },
  };
};
