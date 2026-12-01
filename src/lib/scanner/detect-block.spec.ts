/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { buildObservation, headersWith } from '@/lib/scanner/test-utils/observation-fixture';

import { detectBlock } from './detect-block';

describe('detectBlock', () => {
  it('returns null for an ordinary page', () => {
    expect(detectBlock(buildObservation())).toBeNull();
  });

  it('returns null for a missing page, which is an answer and not a refusal', () => {
    expect(detectBlock(buildObservation({ statusCode: 404 }))).toBeNull();
  });

  it('treats 429 as being told to slow down', () => {
    expect(detectBlock(buildObservation({ statusCode: 429 }))).toMatch(/slow down.*429/);
  });

  it.each([401, 403])('treats %i as a refusal', (statusCode) => {
    expect(detectBlock(buildObservation({ statusCode }))).toBe(`The Target refused the request (HTTP ${statusCode}).`);
  });

  it('treats 503 with Retry-After as being told to slow down', () => {
    const observation = buildObservation({ statusCode: 503, headers: headersWith({ 'Retry-After': '120' }) });

    expect(detectBlock(observation)).toMatch(/slow down.*503/);
  });

  it('does not treat a plain 503 as a block', () => {
    expect(detectBlock(buildObservation({ statusCode: 503 }))).toBeNull();
  });

  it('recognises a bot challenge whatever the status', () => {
    const observation = buildObservation({ headers: headersWith({ 'cf-mitigated': 'challenge' }) });

    expect(detectBlock(observation)).toMatch(/challenge/);
  });
});
