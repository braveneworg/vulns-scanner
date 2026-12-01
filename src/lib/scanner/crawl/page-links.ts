/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { Observation } from '@/lib/scanner/types/Observation';

/** Links to these are files, not pages; requesting them would start a download. */
const FILE_EXTENSION =
  /\.(?:pdf|zip|gz|tar|rar|7z|dmg|exe|msi|pkg|apk|iso|csv|xlsx?|docx?|pptx?|jpe?g|png|gif|webp|svg|ico|bmp|mp3|mp4|m4a|wav|avi|mov|webm|woff2?|ttf|eot)$/i;

const toCrawlableLink = (link: string, target: string): string | null => {
  if (!URL.canParse(link)) {
    return null;
  }

  const address = new URL(link);

  // A different scheme, host or port is a different origin, and so a different Target.
  if (address.origin !== target || FILE_EXTENSION.test(address.pathname)) {
    return null;
  }

  address.hash = '';

  return address.href;
};

/**
 * The links on a Scanned Page that a scan may follow: pages of the same
 * Target, each listed once, in the order they appear. Links are text the
 * Target supplied, so anything that is not a plain same-origin address is
 * dropped here.
 */
export const crawlableLinks = ({ links }: Observation, target: string): string[] => [
  ...new Set(links.map((link) => toCrawlableLink(link, target)).filter((link) => link !== null)),
];
