/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import {
  type BrowserSession,
  type BrowserSessionOptions,
  openBrowserSession,
} from '@/lib/scanner/browser/browser-session';

/** How Playwright words a launch that found no browser build on this machine. */
const NOT_INSTALLED = "Executable doesn't exist";

const INSTALL_FIRST =
  'The headless browser is not installed, and these specs drive the real one. Run "pnpm exec playwright-core install chromium-headless-shell" and run them again.';

/**
 * Opens a session of the real headless browser for a spec. A machine without
 * the browser build fails the spec with the command that installs it: a spec
 * that skipped itself there would read as a pass.
 */
export const openInstalledBrowser = async (options?: BrowserSessionOptions): Promise<BrowserSession> => {
  try {
    return await openBrowserSession(options);
  } catch (error) {
    if (error instanceof Error && error.message.includes(NOT_INSTALLED)) {
      throw new Error(INSTALL_FIRST, { cause: error });
    }

    throw error;
  }
};
