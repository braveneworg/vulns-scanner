import {
  type FixtureResponse,
  type FixtureTarget,
  redirectTo,
  startFixtureTarget,
} from '@/lib/scanner/test-utils/fixture-target';
import { openInstalledBrowser } from '@/lib/scanner/test-utils/installed-browser';

import type { BrowserSession } from './browser-session';

/** The browser module reading a real robots.txt from a fixture Target on this computer. */

const RULES = 'User-agent: *\nDisallow: /private';

const answer = (status: number, body = ''): FixtureResponse => ({
  status,
  headers: { 'content-type': 'text/plain' },
  body,
});

describe('openBrowserSession, reading a real robots.txt', () => {
  let target: FixtureTarget;
  let closed: FixtureTarget;
  let session: BrowserSession;

  /** Sends a request for robots.txt through the given number of redirects before the file. */
  const serveBehindRedirects = (count: number): void => {
    const hops = Array.from({ length: count }, (_, index) => `/hop-${count}-${index + 1}`);
    const paths = ['/robots.txt', ...hops];

    hops.forEach((hop, index) => {
      target.serve(String(paths.at(index)), redirectTo(hop));
    });
    target.serve(String(paths.at(-1)), answer(200, RULES));
  };

  beforeAll(async () => {
    [target, closed] = await Promise.all([startFixtureTarget(), startFixtureTarget()]);
    // Nothing listens at this Target's address any more.
    await closed.close();
    session = await openInstalledBrowser();
  });

  afterAll(async () => {
    await session.close();
    await target.close();
  });

  it('asks the Target for /robots.txt as Chrome would when a visitor types the address', async () => {
    target.serve('/robots.txt', answer(200, RULES));

    await session.readRobotsFile(target.origin);

    expect(target.requestsFor('/robots.txt').at(-1)?.headers).toMatchObject({
      'user-agent': expect.stringMatching(/^(?!.*Headless).* Chrome\/\d+\.0\.0\.0 /),
      'sec-ch-ua': expect.stringMatching(/^(?!.*Headless).*"Google Chrome";v="\d+"/),
      accept: expect.stringMatching(/^text\/html,/),
      'accept-language': 'en-US,en;q=0.9',
      'upgrade-insecure-requests': '1',
      'sec-fetch-mode': 'navigate',
      'sec-fetch-dest': 'document',
    });
  });

  it('returns the file when the Target has one', async () => {
    target.serve('/robots.txt', answer(200, RULES));

    await expect(session.readRobotsFile(target.origin)).resolves.toEqual({ status: 'found', text: RULES });
  });

  it('reads only the first 500 KiB of an oversized file', async () => {
    target.serve('/robots.txt', answer(200, 'x'.repeat(600_000)));

    await expect(session.readRobotsFile(target.origin)).resolves.toEqual({
      status: 'found',
      text: 'x'.repeat(512_000),
    });
  });

  it.each([404, 410, 403])('treats %i as the Target having no robots.txt', async (status) => {
    target.serve('/robots.txt', answer(status));

    await expect(session.readRobotsFile(target.origin)).resolves.toEqual({ status: 'missing' });
  });

  // 301 here is a redirect that names nowhere to go.
  it.each([500, 503, 301])('treats %i as robots.txt being unavailable', async (status) => {
    target.serve('/robots.txt', answer(status));

    await expect(session.readRobotsFile(target.origin)).resolves.toEqual({ status: 'unavailable' });
  });

  it('follows the Target’s redirects to the file, up to five of them', async () => {
    serveBehindRedirects(5);

    await expect(session.readRobotsFile(target.origin)).resolves.toEqual({ status: 'found', text: RULES });
  });

  it('treats a file behind more redirects than that as unavailable', async () => {
    serveBehindRedirects(6);

    await expect(session.readRobotsFile(target.origin)).resolves.toEqual({ status: 'unavailable' });
  });

  it('treats a Target that does not answer as robots.txt being unavailable', async () => {
    await expect(session.readRobotsFile(closed.origin)).resolves.toEqual({ status: 'unavailable' });
  });
});
