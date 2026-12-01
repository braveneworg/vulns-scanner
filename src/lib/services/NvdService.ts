/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import 'server-only';

import { createNvdAnswerRepository, type NvdAnswerRepository } from '@/lib/repositories/NvdAnswerRepository';
import { compareExploitedThenSeverity } from '@/lib/scanner/most-serious-first';
import {
  LOOKUP_UNAVAILABLE,
  type NvdAdvisoryLookup,
  type NvdLookup,
  type NvdLookupOptions,
} from '@/lib/scanner/types/NvdLookup';
import { type NvdAnswer, nvdResponseSchema } from '@/lib/validation/nvd-response';
import { waitFor } from '@/lib/wait-for';

/**
 * Looks up, in the NVD, the Advisories published for the product and version
 * of a Detected Component. Only that product and version are sent; the
 * Target's address never is. Answers are kept locally, so a repeated lookup need not
 * ask again.
 *
 * Everything the NVD asks of its callers is kept in here. A lookup may be
 * made from anywhere, any number at once: requests are sent one at a time, at
 * the NVD's pace, whoever makes them. A lookup never rejects, and it stops
 * when its caller cancels.
 */

const NVD_CVE_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
/** NVD's own recommendation, which also keeps well inside 5 requests per 30 seconds without a key. */
const PAUSE_BETWEEN_REQUESTS_MS = 6000;
const REQUEST_TIMEOUT_MS = 30_000;
/** How long a kept answer is given again without asking. */
const ANSWER_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;
/** An application CPE with a plain version and nothing else specified. Nothing else is ever sent. */
const PLAIN_APPLICATION_CPE = /^cpe:2\.3:a:[a-z0-9_.-]+:[a-z0-9_.-]+:[a-z0-9.]+(?::\*){7}$/;

export interface NvdServiceOptions {
  /** Where answers are kept between lookups. */
  answers?: NvdAnswerRepository;
  /** Sent in the `apiKey` header when present. A lookup must work without one. */
  apiKey?: string;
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
 * last request ended, and who is waiting to send the next, are kept once
 * for the whole process. They are on `globalThis` because the Server Actions
 * that start a scan and a re-check may be bundled apart, and a module-level
 * variable would give each bundle its own pace.
 */
interface NvdPace {
  /** When the last request was answered or given up on, in milliseconds, or null when none has been sent. */
  lastEndedAt: number | null;
  /** Settles when everyone already in line has had their turn, the request they sent included. */
  line: Promise<void>;
}

const store = globalThis as typeof globalThis & { vulnsScannerNvdPace?: NvdPace };

const sharedPace = (): NvdPace => {
  store.vulnsScannerNvdPace ??= { lastEndedAt: null, line: Promise.resolve() };

  return store.vulnsScannerNvdPace;
};

/** The signal of a caller who gave none: it is never cancelled. */
const NEVER_CANCELLED = new AbortController().signal;

const toLookup = ({ advisories, lookedUpAt }: NvdAnswer): NvdLookup => ({
  status: 'found',
  advisories,
  lookedUpAt,
});

/** How the service waits and tells the time. Both are given to it so that specs neither sleep nor depend on the date. */
type Clock = Required<Pick<NvdServiceOptions, 'pause' | 'now'>>;

/**
 * Sends one request when its turn comes: behind whoever was already in line,
 * and then after what is left of the pause since the last request ended. Only
 * one request is ever out at a time, and the pause is counted from its end,
 * which leaves the room under the NVD's limit that its answers take.
 *
 * Answers null, having sent nothing, when the caller cancelled first: they
 * leave the line at once and those behind them wait no longer for it. A
 * request that was sent counts toward the pace whatever became of it.
 */
const sendInTurn = async <Answer>(
  signal: AbortSignal,
  { pause, now }: Clock,
  send: () => Promise<Answer>
): Promise<Answer | null> => {
  const pace = sharedPace();
  const ahead = pace.line;
  const turn = Promise.withResolvers<void>();
  const cancelled = Promise.withResolvers<void>();
  const leave = (): void => {
    cancelled.resolve();
  };

  pace.line = ahead.then(() => turn.promise);
  signal.addEventListener('abort', leave, { once: true });

  try {
    await Promise.race([ahead, cancelled.promise]);

    // Never more than the pause itself: a clock that was set back must not keep a caller waiting for hours.
    const remaining =
      pace.lastEndedAt === null
        ? 0
        : Math.min(PAUSE_BETWEEN_REQUESTS_MS, pace.lastEndedAt + PAUSE_BETWEEN_REQUESTS_MS - now().getTime());

    if (remaining > 0 && !signal.aborted) {
      await Promise.race([pause(remaining), cancelled.promise]);
    }

    if (signal.aborted) {
      return null;
    }

    try {
      return await send();
    } finally {
      pace.lastEndedAt = now().getTime();
    }
  } finally {
    signal.removeEventListener('abort', leave);
    turn.resolve();
  }
};

export const createNvdService = ({
  answers = createNvdAnswerRepository(),
  apiKey,
  fetch: fetchFromNvd = fetch,
  pause = waitFor,
  now = () => new Date(),
}: NvdServiceOptions = {}): NvdService => {
  const request = async (cpeName: string, signal: AbortSignal): Promise<NvdAnswer | null> => {
    const response = await fetchFromNvd(`${NVD_CVE_API}?cpeName=${encodeURIComponent(cpeName)}&isVulnerable`, {
      headers: apiKey === undefined ? {} : { apiKey },
      signal: AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]),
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
  };

  /** What the NVD says now, or null when it was not asked or did not answer. */
  const askNvd = async (cpeName: string, signal: AbortSignal): Promise<NvdAnswer | null> => {
    if (signal.aborted) {
      return null;
    }

    try {
      return await sendInTurn(signal, { pause, now }, () => request(cpeName, signal));
    } catch {
      // NVD is sometimes unavailable. That must end as a line in the Coverage Statement, not a failed scan.
      return null;
    }
  };

  /** The kept answer when it is recent enough and the caller did not ask afresh; otherwise what the NVD says now. */
  const answerFor = async (cpeName: string, { afresh, signal }: Required<NvdLookupOptions>): Promise<NvdLookup> => {
    const kept = await answers.read(cpeName);
    const isRecent = kept !== null && now().getTime() - new Date(kept.lookedUpAt).getTime() < ANSWER_LIFETIME_MS;

    if (kept !== null && isRecent && !afresh) {
      return toLookup(kept);
    }

    const asked = await askNvd(cpeName, signal);

    if (asked !== null) {
      // Keeping the answer saves asking again. Failing to keep it must not lose the answer.
      await answers.save(asked).catch(() => undefined);

      return toLookup(asked);
    }

    // An old answer, shown with its own date, is better than none.
    return kept === null ? LOOKUP_UNAVAILABLE : toLookup(kept);
  };

  return {
    lookup: async (cpeName, { afresh = false, signal = NEVER_CANCELLED } = {}) => {
      if (!PLAIN_APPLICATION_CPE.test(cpeName)) {
        return LOOKUP_UNAVAILABLE;
      }

      // Whatever goes wrong in here is a gap in coverage for the caller to report, never a failure of theirs.
      return answerFor(cpeName, { afresh, signal }).catch(() => LOOKUP_UNAVAILABLE);
    },
  };
};
