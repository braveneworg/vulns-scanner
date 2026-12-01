/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { OpenScanBrowser } from '@/lib/scanner/types/OpenScanBrowser';
import type { ScanBrowser } from '@/lib/scanner/types/ScanBrowser';

/**
 * A way of opening the given browser, as a scan is handed one. Whatever it is
 * told to look for, it opens that browser; closing it does nothing. A spec
 * about the opening or the closing itself builds its own.
 */
export const opening =
  (browser: ScanBrowser): OpenScanBrowser =>
  () =>
    Promise.resolve({ ...browser, close: () => Promise.resolve() });
