/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { type BrowserSession, openBrowserSession } from '@/lib/scanner/browser/browser-session';

import { openInstalledBrowser } from './installed-browser';

vi.mock('@/lib/scanner/browser/browser-session', () => ({ openBrowserSession: vi.fn() }));

const session: BrowserSession = {
  loadPage: vi.fn(),
  readRobotsFile: vi.fn(),
  checkPlainHttp: vi.fn(),
  close: vi.fn(),
};

describe('openInstalledBrowser', () => {
  it('opens a session of the real browser module', async () => {
    vi.mocked(openBrowserSession).mockResolvedValue(session);

    await expect(openInstalledBrowser()).resolves.toBe(session);
  });

  it('hands the session the patterns a spec wants looked for', async () => {
    vi.mocked(openBrowserSession).mockResolvedValue(session);

    await openInstalledBrowser({ contentPatterns: ['jquery v(\\d+)'] });

    expect(openBrowserSession).toHaveBeenCalledExactlyOnceWith({ contentPatterns: ['jquery v(\\d+)'] });
  });

  // A spec that is skipped when the browser is missing reads as a pass. These fail, and say what to run.
  it('fails with the command that installs the browser when the browser is not installed', async () => {
    vi.mocked(openBrowserSession).mockRejectedValue(
      new Error("browserType.launch: Executable doesn't exist at /cache/chromium_headless_shell-1200/headless_shell")
    );

    await expect(openInstalledBrowser()).rejects.toThrow(
      'The headless browser is not installed, and these specs drive the real one. Run "pnpm exec playwright-core install chromium-headless-shell" and run them again.'
    );
  });

  it('passes on any other failure to open the browser as it is', async () => {
    const failure = new Error('The browser still says it is headless, and the scan will not go out as one.');

    vi.mocked(openBrowserSession).mockRejectedValue(failure);

    await expect(openInstalledBrowser()).rejects.toBe(failure);
  });
});
