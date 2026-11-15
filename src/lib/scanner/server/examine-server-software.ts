import type { ComponentFinding } from '@/lib/scanner/types/Finding';
import type { Observation } from '@/lib/scanner/types/Observation';
import type { ServerSoftwareRecord } from '@/lib/scanner/types/ScanResult';
import type { ServerAdvisoryLookup, ServerLookup } from '@/lib/scanner/types/ServerLookup';
import { SEVERITIES } from '@/lib/scanner/types/Severity';

import { detectServerSoftware, type ServerSoftware } from './server-software';

export interface ServerExamination {
  /** One Unconfirmed Finding per product and version that has Advisories. */
  findings: ComponentFinding[];
  /** Every product and version a Target announced, with what came of looking it up. */
  records: ServerSoftwareRecord[];
}

interface Examined {
  record: ServerSoftwareRecord;
  finding: ComponentFinding | null;
}

const UNAVAILABLE: ServerLookup = { status: 'unavailable' };

const toFinding = ({ product, version, sightings }: ServerSoftware, lookup: ServerLookup): ComponentFinding | null => {
  if (lookup.status !== 'found') {
    return null;
  }

  // The lookup's order is kept: Advisories known to be exploited come first.
  const { advisories } = lookup;
  const [mostSerious] = advisories.toSorted(
    (first, second) => SEVERITIES.indexOf(first.severity) - SEVERITIES.indexOf(second.severity)
  );

  return mostSerious === undefined
    ? null
    : {
        kind: 'component',
        component: product,
        version,
        severity: mostSerious.severity,
        // Always Unconfirmed: it rests on what the Target said about itself (ADR 0004).
        confidence: 'Unconfirmed',
        advisories,
        sightings,
      };
};

const describeLookup = (lookup: ServerLookup, finding: ComponentFinding | null): ServerSoftwareRecord['lookup'] => {
  if (lookup.status === 'unavailable') {
    return 'unavailable';
  }

  return finding === null ? 'none' : 'advisories';
};

const examineOne = async (software: ServerSoftware, lookUp: ServerAdvisoryLookup): Promise<Examined> => {
  const { product, version, distribution, cpeName } = software;

  if (cpeName === null) {
    return { record: { product, version, distribution, lookup: 'not-known', lookedUpAt: null }, finding: null };
  }

  // A lookup that fails is a gap in coverage, never a failed scan.
  const lookup = await lookUp(cpeName).catch(() => UNAVAILABLE);
  const finding = toFinding(software, lookup);

  return {
    record: {
      product,
      version,
      distribution,
      lookup: describeLookup(lookup, finding),
      lookedUpAt: lookup.status === 'found' ? lookup.lookedUpAt : null,
    },
    finding,
  };
};

/**
 * Reads the server software a Target announced and asks, one product at a
 * time, which Advisories cover each. Lookups run in sequence because the
 * service behind them is rate-limited.
 */
export const examineServerSoftware = async (
  observations: Observation[],
  lookUp: ServerAdvisoryLookup
): Promise<ServerExamination> => {
  const examined: Examined[] = [];

  for (const software of detectServerSoftware(observations)) {
    examined.push(await examineOne(software, lookUp));
  }

  return {
    findings: examined.flatMap(({ finding }) => (finding === null ? [] : [finding])),
    records: examined.map(({ record }) => record),
  };
};
