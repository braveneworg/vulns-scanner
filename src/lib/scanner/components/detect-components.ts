import { mostSeriousFirst } from '@/lib/scanner/most-serious-first';
import type { Library } from '@/lib/scanner/types/AdvisorySet';
import type { DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import type { ComponentFinding } from '@/lib/scanner/types/Finding';
import type { Observation } from '@/lib/scanner/types/Observation';

import { mergeAdvisories } from './merge-advisories';
import { isVersionInRange } from './version-compare';

/**
 * Component detection reads Observations only (ADR 0003). Signatures come
 * from the advisory data, which the project vendors and validates; what they
 * are matched against — script addresses and values a page reported — is
 * text the Target supplied. Addresses are length-capped before any pattern
 * runs, and a value only counts if it looks like a version.
 */

interface LibraryMatcher {
  name: string;
  addressPatterns: RegExp[];
  fileNamePatterns: RegExp[];
  runtimeExpressions: string[];
  /** Pattern sources exactly as handed to the browser, which reports its matches by source. */
  contentPatterns: string[];
}

/** The advisory data writes this where a version belongs in a pattern. */
const VERSION_PLACEHOLDER = '§§version§§';
const VERSION_PATTERN = String.raw`[0-9][0-9.a-z_\-]+`;
const LOOKS_LIKE_VERSION = /^\d[\w.+-]{0,40}$/;
const MAX_ADDRESS_LENGTH = 2048;

const fillInVersion = (source: string): string => source.replaceAll(VERSION_PLACEHOLDER, VERSION_PATTERN);

const compiles = (source: string): boolean => {
  try {
    return new RegExp(source) instanceof RegExp;
  } catch {
    // One bad signature in the data must not stop a scan.
    return false;
  }
};

/** The usable pattern sources, with the version placeholder filled in. */
const patternSources = (sources: string[]): string[] => sources.map(fillInVersion).filter(compiles);

const compilePatterns = (sources: string[]): RegExp[] => patternSources(sources).map((source) => new RegExp(source));

const toMatcher = ({ name, signatures }: Library): LibraryMatcher => ({
  name,
  addressPatterns: compilePatterns(signatures.addressPatterns),
  fileNamePatterns: compilePatterns(signatures.fileNamePatterns),
  runtimeExpressions: signatures.runtimeExpressions,
  contentPatterns: patternSources(signatures.contentPatterns),
});

/** The version pattern is greedy enough to swallow a `.min` suffix, so it is trimmed off, as Retire.js does. */
const withoutMinSuffix = (version: string): string => version.replace(/[.-]min$/, '');

const firstVersion = (patterns: RegExp[], text: string): string | undefined => {
  const version = patterns.map((pattern) => pattern.exec(text)?.[1]).find((captured) => captured !== undefined);

  return version === undefined ? undefined : withoutMinSuffix(version);
};

const versionFromScript = (matcher: LibraryMatcher, scriptAddress: string): string | undefined => {
  if (scriptAddress.length > MAX_ADDRESS_LENGTH || !URL.canParse(scriptAddress)) {
    return undefined;
  }

  const fileName = new URL(scriptAddress).pathname.split('/').at(-1) ?? '';

  return firstVersion(matcher.fileNamePatterns, fileName) ?? firstVersion(matcher.addressPatterns, scriptAddress);
};

/** What one Scanned Page shows of one library: each version seen, with the evidence for it. */
const versionsOnPage = (matcher: LibraryMatcher, observation: Observation): Map<string, string[]> => {
  const fromScripts = observation.scriptAddresses.map((scriptAddress): [string | undefined, string] => [
    versionFromScript(matcher, scriptAddress),
    `Loaded from ${scriptAddress}`,
  ]);
  const fromRuntime = observation.runtimeValues
    .filter(({ expression }) => matcher.runtimeExpressions.includes(expression))
    .map(({ value }): [string, string] => [value, `The running page reported version ${value}`]);
  const fromContent = observation.contentMatches
    .filter(({ pattern }) => matcher.contentPatterns.includes(pattern))
    .map(({ version, scriptAddress }): [string, string] => [
      withoutMinSuffix(version),
      `Found in the code of ${scriptAddress}`,
    ]);
  const versions = new Map<string, string[]>();

  for (const [version, evidence] of [...fromScripts, ...fromRuntime, ...fromContent]) {
    if (version !== undefined && LOOKS_LIKE_VERSION.test(version)) {
      versions.set(version, [...new Set([...(versions.get(version) ?? []), evidence])]);
    }
  }

  return versions;
};

const detectLibrary = (matcher: LibraryMatcher, observations: Observation[]): DetectedComponent[] => {
  const components = new Map<string, DetectedComponent>();

  for (const observation of observations) {
    for (const [version, evidence] of versionsOnPage(matcher, observation)) {
      const component = components.get(version) ?? { name: matcher.name, version, sightings: [] };

      component.sightings.push({ pageAddress: observation.pageAddress, evidence });
      components.set(version, component);
    }
  }

  return [...components.values()];
};

/** Every expression the browser should evaluate in each page so that libraries can report their own version. */
export const runtimeExpressionsOf = (libraries: Library[]): string[] => [
  ...new Set(libraries.flatMap(({ signatures }) => signatures.runtimeExpressions)),
];

/**
 * Every pattern the browser should look for inside the script files a page
 * loads, so that a library bundled into the Target's own code is recognised.
 * The browser reports each match by the pattern's source.
 */
export const contentPatternsOf = (libraries: Library[]): string[] => [
  ...new Set(libraries.flatMap(({ signatures }) => patternSources(signatures.contentPatterns))),
];

/**
 * Establishes which libraries, at which versions, the Target served. Each
 * library and version is one Detected Component, listing every Scanned Page
 * it was seen on.
 */
export const detectComponents = (observations: Observation[], libraries: Library[]): DetectedComponent[] =>
  libraries.flatMap((library) => detectLibrary(toMatcher(library), observations));

/**
 * One Finding per Detected Component that has matching Advisories — never one
 * per Advisory (ADR 0004). The Advisories are those the Retire.js data says
 * cover its version, together with those the NVD listed when the scan asked.
 * These are Confirmed: the version was read from what the Target served, not
 * from a banner it reported about itself.
 */
export const componentFindings = (components: DetectedComponent[], libraries: Library[]): ComponentFinding[] =>
  components.flatMap(({ name, version, sightings, nvd }): ComponentFinding[] => {
    const fromRetire = libraries
      .filter((library) => library.name === name)
      .flatMap((library) => library.advisories)
      .filter(({ range }) => range !== null && isVersionInRange(version, range));
    // Known exploited first, so the most serious is not always the first listed.
    const advisories = mergeAdvisories(fromRetire, nvd?.status === 'found' ? nvd.advisories : []);
    const [mostSerious] = mostSeriousFirst(advisories);

    return mostSerious === undefined
      ? []
      : [
          {
            kind: 'component',
            component: name,
            version,
            severity: mostSerious.severity,
            confidence: 'Confirmed',
            advisories,
            sightings,
          },
        ];
  });
