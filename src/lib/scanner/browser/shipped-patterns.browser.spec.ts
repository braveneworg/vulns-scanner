/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { ADDRESS_INTO_PAGE, CODE_PATTERNS, STORED_CREDENTIAL } from '@/lib/scanner/checks/code-patterns';
import { SECRET_PATTERNS } from '@/lib/scanner/checks/secret-patterns';
import { type FixtureTarget, page, script, startFixtureTarget } from '@/lib/scanner/test-utils/fixture-target';
import { openInstalledBrowser } from '@/lib/scanner/test-utils/installed-browser';
import {
  ADDRESS_INTO_PAGE_SAMPLES,
  NOT_ADDRESS_INTO_PAGE,
  NOT_SECRETS,
  NOT_STORED_CREDENTIALS,
  type PatternSamples,
  SECRET_SAMPLES,
  STORED_CREDENTIAL_SAMPLES,
} from '@/lib/scanner/test-utils/pattern-samples';
import type { Observation } from '@/lib/scanner/types/Observation';

import type { BrowserSession } from './browser-session';

/**
 * The patterns a scan ships with are written and specified in Node, and
 * compiled for real in the scan's Chromium. The two are different versions of
 * one engine and have disagreed before: a pattern that one of them reads
 * differently, or cannot compile, simply never matches in a scan. Here every
 * sample the Node specs hold the patterns to is served as a script file and
 * looked inside by the real browser, which must recognise exactly the same.
 */

type Sighting = Pick<Observation['codeSightings'][number], 'kind' | 'scriptAddress'>;

describe('the patterns a scan ships with, in the scan’s own browser', () => {
  let target: FixtureTarget;
  let session: BrowserSession;

  /** Serves each sample as a script file of its own, on one page, and has the browser load it. */
  const observe = async (name: string, samples: PatternSamples): Promise<Observation> => {
    const paths = samples.map((_sample, index) => `/${name}-${index}.js`);

    samples.forEach(([, text], index) => {
      target.serve(String(paths.at(index)), script(text));
    });
    target.serve(`/${name}`, page(paths.map((path) => `<script src="${path}"></script>`).join('')));

    const load = await session.loadPage(target.at(`/${name}`));

    if (load.kind !== 'loaded') {
      throw new Error(`The fixture page did not load: ${load.reason}`);
    }

    return load.observation;
  };

  /** Each sample's label with the kinds the browser sighted in its script file, each kind once. */
  const kindsBySample = (name: string, samples: PatternSamples, sightings: Sighting[]): [string, string[]][] =>
    samples.map(([label], index) => [
      label,
      [
        ...new Set(
          sightings
            .filter(({ scriptAddress }) => scriptAddress === target.at(`/${name}-${index}.js`))
            .map(({ kind }) => kind)
        ),
      ],
    ]);

  const expecting = (samples: PatternSamples, kinds: (label: string) => string[]): [string, string[]][] =>
    samples.map(([label]) => [label, kinds(label)]);

  beforeAll(async () => {
    // The browser first: where it is not installed nothing else is started, and nothing is left open.
    session = await openInstalledBrowser({ secretPatterns: [...SECRET_PATTERNS], codePatterns: [...CODE_PATTERNS] });
    target = await startFixtureTarget();

    return async (): Promise<void> => {
      await Promise.all([session.close(), target.close()]);
    };
  });

  it('recognises every sample of a secret as its kind', async () => {
    const samples: PatternSamples = SECRET_SAMPLES.map(([kind, secret]) => [
      kind,
      `var config = { value: "${secret}" };`,
    ]);
    const { secretSightings } = await observe('secret', samples);

    expect(kindsBySample('secret', samples, secretSightings)).toEqual(expecting(samples, (kind) => [kind]));
  });

  it('mistakes none of the look-alikes for a secret', async () => {
    const { secretSightings } = await observe('not-secret', NOT_SECRETS);

    expect(kindsBySample('not-secret', NOT_SECRETS, secretSightings)).toEqual(expecting(NOT_SECRETS, () => []));
  });

  it('recognises every sample of an address written into the page', async () => {
    const { codeSightings } = await observe('write', ADDRESS_INTO_PAGE_SAMPLES);

    expect(kindsBySample('write', ADDRESS_INTO_PAGE_SAMPLES, codeSightings)).toEqual(
      expecting(ADDRESS_INTO_PAGE_SAMPLES, () => [ADDRESS_INTO_PAGE])
    );
  });

  it('mistakes none of the harmless writes for one', async () => {
    const { codeSightings } = await observe('not-write', NOT_ADDRESS_INTO_PAGE);

    expect(kindsBySample('not-write', NOT_ADDRESS_INTO_PAGE, codeSightings)).toEqual(
      expecting(NOT_ADDRESS_INTO_PAGE, () => [])
    );
  });

  it('recognises every sample of a credential kept in web storage', async () => {
    const { codeSightings } = await observe('stored', STORED_CREDENTIAL_SAMPLES);

    expect(kindsBySample('stored', STORED_CREDENTIAL_SAMPLES, codeSightings)).toEqual(
      expecting(STORED_CREDENTIAL_SAMPLES, () => [STORED_CREDENTIAL])
    );
  });

  it('mistakes none of the other uses of web storage for one', async () => {
    const { codeSightings } = await observe('not-stored', NOT_STORED_CREDENTIALS);

    expect(kindsBySample('not-stored', NOT_STORED_CREDENTIALS, codeSightings)).toEqual(
      expecting(NOT_STORED_CREDENTIALS, () => [])
    );
  });

  // A sample the browser gave up on would count as "nothing recognised" above.
  it('looks inside every one of those script files', async () => {
    const { unexaminedScripts } = await observe('examined', [...NOT_SECRETS, ...NOT_ADDRESS_INTO_PAGE]);

    expect(unexaminedScripts).toEqual([]);
  });
});
