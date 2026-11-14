import type { Advisory, Library } from '@/lib/scanner/types/AdvisorySet';
import type { ComponentFinding, Sighting } from '@/lib/scanner/types/Finding';
import type { Observation } from '@/lib/scanner/types/Observation';
import { SEVERITIES } from '@/lib/scanner/types/Severity';

import { isVersionInRange } from './version-compare';

/**
 * Component detection reads Observations only (ADR 0003). Signatures come
 * from the advisory data, which the project vendors and validates; what they
 * are matched against — script addresses and values a page reported — is
 * text the Target supplied. Addresses are length-capped before any pattern
 * runs, and a value only counts if it looks like a version.
 */

/** Third-party software whose identity and version the scan established from the Target's responses. */
export interface DetectedComponent {
  name: string;
  version: string;
  sightings: Sighting[];
}

interface LibraryMatcher {
  name: string;
  addressPatterns: RegExp[];
  fileNamePatterns: RegExp[];
  runtimeExpressions: string[];
}

/** The advisory data writes this where a version belongs in a pattern. */
const VERSION_PLACEHOLDER = '§§version§§';
const VERSION_PATTERN = String.raw`[0-9][0-9.a-z_\-]+`;
const LOOKS_LIKE_VERSION = /^\d[\w.+-]{0,40}$/;
const MAX_ADDRESS_LENGTH = 2048;

const compilePatterns = (sources: string[]): RegExp[] =>
  sources.flatMap((source) => {
    try {
      return [new RegExp(source.replaceAll(VERSION_PLACEHOLDER, VERSION_PATTERN))];
    } catch {
      // One bad signature in the data must not stop a scan.
      return [];
    }
  });

const toMatcher = ({ name, signatures }: Library): LibraryMatcher => ({
  name,
  addressPatterns: compilePatterns(signatures.addressPatterns),
  fileNamePatterns: compilePatterns(signatures.fileNamePatterns),
  runtimeExpressions: signatures.runtimeExpressions,
});

/** The version pattern is greedy enough to swallow a `.min` suffix, so it is trimmed off, as Retire.js does. */
const firstVersion = (patterns: RegExp[], text: string): string | undefined =>
  patterns
    .map((pattern) => pattern.exec(text)?.[1])
    .find((version) => version !== undefined)
    ?.replace(/[.-]min$/, '');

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
  const versions = new Map<string, string[]>();

  for (const [version, evidence] of [...fromScripts, ...fromRuntime]) {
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
 * Establishes which libraries, at which versions, the Target served. Each
 * library and version is one Detected Component, listing every Scanned Page
 * it was seen on.
 */
export const detectComponents = (observations: Observation[], libraries: Library[]): DetectedComponent[] =>
  libraries.flatMap((library) => detectLibrary(toMatcher(library), observations));

const bySeverity = (first: Advisory, second: Advisory): number =>
  SEVERITIES.indexOf(first.severity) - SEVERITIES.indexOf(second.severity);

/**
 * One Finding per Detected Component that has matching Advisories — never one
 * per Advisory (ADR 0004). These are Confirmed: the version was read from what
 * the Target served, not from a banner it reported about itself.
 */
export const componentFindings = (components: DetectedComponent[], libraries: Library[]): ComponentFinding[] =>
  components.flatMap(({ name, version, sightings }): ComponentFinding[] => {
    const advisories = libraries
      .filter((library) => library.name === name)
      .flatMap((library) => library.advisories)
      .filter(({ range }) => isVersionInRange(version, range))
      .toSorted(bySeverity);
    const [mostSerious] = advisories;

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
