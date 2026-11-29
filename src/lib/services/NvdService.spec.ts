import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

import { createNvdAnswerRepository } from '@/lib/repositories/NvdAnswerRepository';

import { createNvdService, type NvdServiceOptions } from './NvdService';

const CPE = 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*';
const OTHER_CPE = 'cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*';
const THIRD_CPE = 'cpe:2.3:a:openssl:openssl:1.1.1:*:*:*:*:*:*:*';
const NOW = new Date('2026-11-14T12:00:00.000Z');
const DAY_MS = 24 * 60 * 60 * 1000;

const cve = (id: string, overrides: Record<string, unknown> = {}) => ({
  cve: {
    id,
    descriptions: [
      { lang: 'es', value: 'Descripción.' },
      { lang: 'en', value: `Description of ${id}.` },
    ],
    metrics: { cvssMetricV31: [{ type: 'Primary', cvssData: { baseSeverity: 'HIGH' } }] },
    ...overrides,
  },
});

const answer = (vulnerabilities: unknown[], status = 200): Response =>
  Response.json({ totalResults: vulnerabilities.length, vulnerabilities }, { status });

describe('NvdService', () => {
  let cacheDirectory: string;
  let fetchMock: ReturnType<typeof vi.fn<typeof fetch>>;
  let pause: ReturnType<typeof vi.fn<(milliseconds: number) => Promise<void>>>;

  const service = (overrides: Partial<NvdServiceOptions> = {}) =>
    createNvdService({
      answers: createNvdAnswerRepository(cacheDirectory),
      fetch: fetchMock,
      pause,
      now: () => NOW,
      ...overrides,
    });

  beforeEach(async () => {
    cacheDirectory = await mkdtemp(path.join(tmpdir(), 'nvd-'));
    fetchMock = vi.fn<typeof fetch>();
    pause = vi.fn(() => Promise.resolve());
  });

  afterEach(async () => {
    await rm(cacheDirectory, { recursive: true, force: true });
    // The pace is kept for the whole process, so each spec must hand the next one a process that has asked nothing.
    Reflect.deleteProperty(globalThis, 'vulnsScannerNvdPace');
    vi.useRealTimers();
  });

  describe('asking NVD', () => {
    it('asks for the entries that mark this product and version vulnerable', async () => {
      fetchMock.mockResolvedValue(answer([]));

      await service().lookup(CPE);

      expect(String(fetchMock.mock.calls[0]?.[0])).toBe(
        'https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe%3A2.3%3Aa%3Af5%3Anginx%3A1.18.0%3A*%3A*%3A*%3A*%3A*%3A*%3A*&isVulnerable'
      );
    });

    it('sends no key when none is configured', async () => {
      fetchMock.mockResolvedValue(answer([]));

      await service().lookup(CPE);

      expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).has('apiKey')).toBe(false);
    });

    it('sends a configured key in the apiKey header, never in the address', async () => {
      fetchMock.mockResolvedValue(answer([]));

      await service({ apiKey: 'test-key-123' }).lookup(CPE);

      expect([
        new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get('apiKey'),
        String(fetchMock.mock.calls[0]?.[0]).includes('test-key-123'),
      ]).toEqual(['test-key-123', false]);
    });

    it('waits six seconds between requests, as NVD asks, but not before the first', async () => {
      fetchMock.mockImplementation(() => Promise.resolve(answer([])));
      const nvd = service();

      await nvd.lookup(CPE);
      await nvd.lookup(OTHER_CPE);

      expect(pause.mock.calls).toEqual([[6000]]);
    });

    it('waits on a real timer and reads the real clock when left to its defaults', async () => {
      // The clock is held still, so what is left of the six seconds is all of them. The timer is observed and
      // fired at once, so the test neither sleeps nor races file I/O against a fake timer.
      vi.useFakeTimers({ toFake: ['Date'], now: NOW });
      const setTimer = vi.spyOn(globalThis, 'setTimeout').mockImplementation((callback: () => void) => {
        callback();

        return 0 as unknown as ReturnType<typeof setTimeout>;
      });

      fetchMock.mockImplementation(() => Promise.resolve(answer([])));
      const nvd = createNvdService({ answers: createNvdAnswerRepository(cacheDirectory), fetch: fetchMock });

      await nvd.lookup(CPE);
      const result = await nvd.lookup(OTHER_CPE);
      const waits = setTimer.mock.calls.map(([, milliseconds]) => milliseconds);

      setTimer.mockRestore();

      expect([waits, result]).toEqual([[6000], { status: 'found', advisories: [], lookedUpAt: NOW.toISOString() }]);
    });

    it('refuses a name that is not a plain application CPE, without asking', async () => {
      await expect(service().lookup('cpe:2.3:a:f5:nginx:1.18.0&apiKey=x')).resolves.toEqual({ status: 'unavailable' });
      expect(fetchMock).not.toHaveBeenCalled();
    });
  });

  describe('keeping the NVD’s pace', () => {
    const at = (seconds: number) => (): Date => new Date(NOW.getTime() + seconds * 1000);

    // Each scan and each re-check makes a service of its own. The pace belongs to none of them.
    it('keeps one pace for every request, whichever caller makes it', async () => {
      fetchMock.mockImplementation(() => Promise.resolve(answer([])));

      await service().lookup(CPE);
      await service().lookup(OTHER_CPE);

      expect(pause.mock.calls).toEqual([[6000]]);
    });

    it('does not wait once six seconds have passed since the last request', async () => {
      fetchMock.mockImplementation(() => Promise.resolve(answer([])));

      await service().lookup(CPE);
      await service({ now: at(6) }).lookup(OTHER_CPE);

      expect(pause).not.toHaveBeenCalled();
    });

    it('waits only for what is left of the six seconds', async () => {
      fetchMock.mockImplementation(() => Promise.resolve(answer([])));

      await service().lookup(CPE);
      await service({ now: at(2) }).lookup(OTHER_CPE);

      expect(pause.mock.calls).toEqual([[4000]]);
    });

    it('holds back a request made while another caller’s wait is still running', async () => {
      const waiting = Promise.withResolvers<void>();

      fetchMock.mockImplementation(() => Promise.resolve(answer([])));
      pause.mockReturnValue(waiting.promise);
      await service().lookup(CPE);

      const lookups = Promise.all([service().lookup(OTHER_CPE), service().lookup(THIRD_CPE)]);

      await vi.waitFor(() => {
        expect(pause).toHaveBeenCalledOnce();
      });
      const sentWhileWaiting = fetchMock.mock.calls.length;

      waiting.resolve();
      await lookups;

      expect([sentWhileWaiting, fetchMock.mock.calls.length]).toEqual([1, 3]);
    });

    it('sends requests made at the same moment one after another, each after its own wait', async () => {
      fetchMock.mockImplementation(() => Promise.resolve(answer([])));

      await Promise.all([service().lookup(CPE), service().lookup(OTHER_CPE), service().lookup(THIRD_CPE)]);

      expect(pause.mock.calls).toEqual([[6000], [6000]]);
    });

    it('counts a request the NVD did not answer toward the pace', async () => {
      fetchMock.mockRejectedValueOnce(new Error('fetch failed')).mockResolvedValue(answer([]));

      await service().lookup(CPE);
      await service().lookup(OTHER_CPE);

      expect(pause.mock.calls).toEqual([[6000]]);
    });

    it('does not make a lookup answered from the local copy wait', async () => {
      fetchMock.mockImplementation(() => Promise.resolve(answer([])));
      await service().lookup(CPE);

      await service().lookup(CPE);

      expect(pause).not.toHaveBeenCalled();
    });
  });

  describe('when the caller cancels', () => {
    /** A request that stays unanswered until its signal is aborted, as a real one does. */
    const unanswered = (_address: string | URL | Request, init?: RequestInit): Promise<Response> =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new Error('This operation was aborted'));
        });
      });

    it('does not ask at all for a caller that has already cancelled', async () => {
      await expect(service().lookup(CPE, { signal: AbortSignal.abort() })).resolves.toEqual({ status: 'unavailable' });
      expect([fetchMock.mock.calls.length, pause.mock.calls.length]).toEqual([0, 0]);
    });

    it('still answers such a caller from the local copy, which needs no asking', async () => {
      fetchMock.mockResolvedValue(answer([cve('CVE-2021-23017')]));
      const kept = await service().lookup(CPE);

      await expect(service().lookup(CPE, { signal: AbortSignal.abort() })).resolves.toEqual(kept);
    });

    it('leaves the line at once when cancelled while waiting its turn', async () => {
      const controller = new AbortController();

      fetchMock.mockImplementation(() => Promise.resolve(answer([])));
      pause.mockReturnValue(new Promise(() => undefined));
      await service().lookup(CPE);

      const waiting = service().lookup(OTHER_CPE, { signal: controller.signal });

      await vi.waitFor(() => {
        expect(pause).toHaveBeenCalledOnce();
      });
      controller.abort();

      await expect(waiting).resolves.toEqual({ status: 'unavailable' });
      expect(fetchMock).toHaveBeenCalledOnce();
    });

    it('does not hold up a caller waiting behind it when it leaves', async () => {
      const controller = new AbortController();
      // Nothing is read from disk here, so the two callers join the line in the order they asked.
      const answers = { read: () => Promise.resolve(null), save: () => Promise.resolve() };

      fetchMock.mockImplementation(() => Promise.resolve(answer([])));
      pause.mockReturnValueOnce(new Promise(() => undefined));
      await service({ answers }).lookup(CPE);

      const leaving = service({ answers }).lookup(OTHER_CPE, { signal: controller.signal });
      const behind = service({ answers }).lookup(THIRD_CPE);

      await vi.waitFor(() => {
        expect(pause).toHaveBeenCalledOnce();
      });
      controller.abort();
      await leaving;

      await expect(behind).resolves.toMatchObject({ status: 'found' });
    });

    it('does not count a request it never sent toward the pace', async () => {
      const controller = new AbortController();

      fetchMock.mockImplementation(() => Promise.resolve(answer([])));
      pause.mockReturnValueOnce(new Promise(() => undefined));
      await service().lookup(CPE);

      const leaving = service().lookup(OTHER_CPE, { signal: controller.signal });

      await vi.waitFor(() => {
        expect(pause).toHaveBeenCalledOnce();
      });
      controller.abort();
      await leaving;
      await service({ now: () => new Date(NOW.getTime() + 6000) }).lookup(THIRD_CPE);

      // Six seconds after the one request that was sent, the next goes out with no further wait.
      expect(pause).toHaveBeenCalledOnce();
    });

    it('abandons the request in flight', async () => {
      const controller = new AbortController();

      fetchMock.mockImplementation(unanswered);
      const asking = service().lookup(CPE, { signal: controller.signal });

      await vi.waitFor(() => {
        expect(fetchMock).toHaveBeenCalledOnce();
      });
      controller.abort();

      await expect(asking).resolves.toEqual({ status: 'unavailable' });
    });

    it('counts a request it had already sent toward the pace all the same', async () => {
      const controller = new AbortController();

      fetchMock.mockImplementationOnce(unanswered).mockImplementation(() => Promise.resolve(answer([])));
      const asking = service().lookup(CPE, { signal: controller.signal });

      await vi.waitFor(() => {
        expect(fetchMock).toHaveBeenCalledOnce();
      });
      controller.abort();
      await asking;
      await service().lookup(OTHER_CPE);

      expect(pause.mock.calls).toEqual([[6000]]);
    });

    it('gives a request half a minute to be answered, cancelled or not', async () => {
      const timeout = vi.spyOn(AbortSignal, 'timeout');

      fetchMock.mockResolvedValue(answer([]));
      await service().lookup(CPE);

      expect(timeout).toHaveBeenCalledExactlyOnceWith(30_000);
    });
  });

  describe('never failing its caller', () => {
    it('answers with what the NVD said even when that answer cannot be kept', async () => {
      const answers = {
        read: () => Promise.resolve(null),
        save: () => Promise.reject(new Error('EACCES: permission denied')),
      };

      fetchMock.mockResolvedValue(answer([cve('CVE-2021-23017')]));

      await expect(service({ answers }).lookup(CPE)).resolves.toMatchObject({
        status: 'found',
        advisories: [{ identifiers: ['CVE-2021-23017'] }],
      });
    });

    it('answers that the NVD could not be asked when something it relies on fails outright', async () => {
      const answers = {
        read: () => Promise.reject(new Error('EIO: i/o error')),
        save: () => Promise.resolve(),
      };

      await expect(service({ answers }).lookup(CPE)).resolves.toEqual({ status: 'unavailable' });
    });
  });

  describe('reading the answer', () => {
    it('turns each entry into an Advisory with its identifier, English summary and a link to NVD', async () => {
      fetchMock.mockResolvedValue(answer([cve('CVE-2021-23017')]));

      await expect(service().lookup(CPE)).resolves.toEqual({
        status: 'found',
        lookedUpAt: NOW.toISOString(),
        advisories: [
          {
            summary: 'Description of CVE-2021-23017.',
            severity: 'High',
            identifiers: ['CVE-2021-23017'],
            references: ['https://nvd.nist.gov/vuln/detail/CVE-2021-23017'],
            range: null,
          },
        ],
      });
    });

    it.each([
      [{ cvssMetricV40: [{ cvssData: { baseSeverity: 'CRITICAL' } }] }, 'Critical'],
      [{ cvssMetricV30: [{ cvssData: { baseSeverity: 'LOW' } }] }, 'Low'],
      [{ cvssMetricV2: [{ baseSeverity: 'MEDIUM', cvssData: {} }] }, 'Medium'],
      [{ cvssMetricV31: [{ cvssData: { baseSeverity: 'NONE' } }] }, 'Informational'],
      [{}, 'Medium'],
    ])('reads Severity from %j as %s', async (metrics, severity) => {
      fetchMock.mockResolvedValue(answer([cve('CVE-2020-0001', { metrics })]));

      await expect(service().lookup(CPE)).resolves.toMatchObject({ advisories: [{ severity }] });
    });

    it('marks an entry in the Known Exploited Vulnerabilities catalogue and lists it first', async () => {
      fetchMock.mockResolvedValue(
        answer([
          cve('CVE-2020-0001', { metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'CRITICAL' } }] } }),
          cve('CVE-2020-0002', { cisaExploitAdd: '2022-03-25' }),
          cve('CVE-2020-0003', { metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'LOW' } }] } }),
        ])
      );

      await expect(service().lookup(CPE)).resolves.toMatchObject({
        advisories: [
          { identifiers: ['CVE-2020-0002'], knownExploitedSince: '2022-03-25' },
          { identifiers: ['CVE-2020-0001'] },
          { identifiers: ['CVE-2020-0003'] },
        ],
      });
    });

    it('shortens a very long description', async () => {
      fetchMock.mockResolvedValue(
        answer([cve('CVE-2020-0001', { descriptions: [{ lang: 'en', value: 'x'.repeat(900) }] })])
      );
      const result = await service().lookup(CPE);

      expect(result).toMatchObject({ advisories: [{ summary: `${'x'.repeat(299)}…` }] });
    });

    it.each([
      ['an error status', () => Promise.resolve(answer([], 503))],
      ['a failed request', () => Promise.reject(new Error('fetch failed'))],
      ['an answer that is not the expected shape', () => Promise.resolve(Response.json({ vulnerabilities: 'none' }))],
    ])('reports the lookup unavailable after %s', async (_description, respond) => {
      fetchMock.mockImplementation(respond);

      await expect(service().lookup(CPE)).resolves.toEqual({ status: 'unavailable' });
    });
  });

  describe('the local copy', () => {
    it('answers a repeated lookup from the local copy without asking NVD again', async () => {
      fetchMock.mockResolvedValue(answer([cve('CVE-2021-23017')]));
      const first = await service().lookup(CPE);

      await expect(service().lookup(CPE)).resolves.toEqual(first);
      expect(fetchMock).toHaveBeenCalledOnce();
    });

    it('asks again once the local copy is more than a week old', async () => {
      fetchMock.mockImplementation(() => Promise.resolve(answer([])));
      await service().lookup(CPE);

      await service({ now: () => new Date(NOW.getTime() + 8 * DAY_MS) }).lookup(CPE);

      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it('falls back to an old local copy, with its own date, when NVD cannot be reached', async () => {
      fetchMock.mockResolvedValueOnce(answer([cve('CVE-2021-23017')]));
      await service().lookup(CPE);
      fetchMock.mockRejectedValue(new Error('fetch failed'));

      await expect(service({ now: () => new Date(NOW.getTime() + 8 * DAY_MS) }).lookup(CPE)).resolves.toMatchObject({
        status: 'found',
        lookedUpAt: NOW.toISOString(),
        advisories: [{ identifiers: ['CVE-2021-23017'] }],
      });
    });

    describe('when a caller asks afresh, as a re-check does', () => {
      const LATER = new Date(NOW.getTime() + DAY_MS);

      it('asks NVD even though the local copy is recent, and answers with what it says now', async () => {
        fetchMock.mockResolvedValueOnce(answer([]));
        await service().lookup(CPE);
        fetchMock.mockResolvedValueOnce(answer([cve('CVE-2026-0001')]));

        await expect(service({ now: () => LATER }).lookup(CPE, { afresh: true })).resolves.toMatchObject({
          status: 'found',
          lookedUpAt: LATER.toISOString(),
          advisories: [{ identifiers: ['CVE-2026-0001'] }],
        });
      });

      it('keeps the new answer as the local copy', async () => {
        fetchMock.mockResolvedValueOnce(answer([]));
        await service().lookup(CPE);
        fetchMock.mockResolvedValueOnce(answer([cve('CVE-2026-0001')]));
        await service({ now: () => LATER }).lookup(CPE, { afresh: true });

        await expect(service({ now: () => LATER }).lookup(CPE)).resolves.toMatchObject({
          advisories: [{ identifiers: ['CVE-2026-0001'] }],
        });
      });

      it('falls back to the local copy, with its own date, when NVD cannot be reached', async () => {
        fetchMock.mockResolvedValueOnce(answer([cve('CVE-2021-23017')]));
        await service().lookup(CPE);
        fetchMock.mockRejectedValue(new Error('fetch failed'));

        await expect(service({ now: () => LATER }).lookup(CPE, { afresh: true })).resolves.toMatchObject({
          status: 'found',
          lookedUpAt: NOW.toISOString(),
          advisories: [{ identifiers: ['CVE-2021-23017'] }],
        });
      });
    });

    it('does not keep a failed lookup', async () => {
      fetchMock.mockRejectedValue(new Error('fetch failed'));

      await service().lookup(CPE);

      await expect(readdir(cacheDirectory)).resolves.toEqual([]);
    });
  });
});
