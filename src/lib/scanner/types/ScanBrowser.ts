/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { PageLoader } from './PageLoader';
import type { PlainHttpBehaviour } from './PlainHttpBehaviour';
import type { RobotsFile } from './RobotsFile';

/** What a scan asks of its browser once it is open. Opening it, and closing it, are in `OpenScanBrowser.ts`. */
export interface ScanBrowser {
  loadPage: PageLoader;
  /** The single permitted request to a path nothing linked to: a Passive Scan guesses no other. */
  readRobotsFile: (target: string) => Promise<RobotsFile>;
  /** Whether a plain-HTTP request for the Target's front page is sent on to HTTPS. */
  checkPlainHttp: (target: string) => Promise<PlainHttpBehaviour>;
}
