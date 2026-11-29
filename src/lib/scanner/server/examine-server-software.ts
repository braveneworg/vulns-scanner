import 'server-only';

import { mostSeriousFirst } from '@/lib/scanner/most-serious-first';
import type { ComponentFinding } from '@/lib/scanner/types/Finding';
import type { NvdAdvisoryLookup, NvdLookup } from '@/lib/scanner/types/NvdLookup';
import type { Observation } from '@/lib/scanner/types/Observation';
import type { ServerSoftwareRecord } from '@/lib/scanner/types/ServerSoftwareRecord';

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

const toFinding = ({ product, version, sightings }: ServerSoftware, lookup: NvdLookup): ComponentFinding | null => {
  if (lookup.status !== 'found') {
    return null;
  }

  // The lookup's order is kept: Advisories known to be exploited come first.
  const { advisories } = lookup;
  const [mostSerious] = mostSeriousFirst(advisories);

  return mostSerious === undefined
    ? null
    : {
        kind: 'component',
        component: product,
        version,
        severity: mostSerious.severity,
        // Always Unconfirmed: it rests on what the Target said about itself, which a Target can misstate.
        confidence: 'Unconfirmed',
        advisories,
        sightings,
      };
};

const describeLookup = (lookup: NvdLookup, finding: ComponentFinding | null): ServerSoftwareRecord['lookup'] => {
  if (lookup.status === 'unavailable') {
    return 'unavailable';
  }

  return finding === null ? 'none' : 'advisories';
};

const examineOne = async (software: ServerSoftware, lookUp: NvdAdvisoryLookup): Promise<Examined> => {
  const { product, version, distribution, cpeName } = software;

  if (cpeName === null) {
    return { record: { product, version, distribution, lookup: 'not-known', lookedUpAt: null }, finding: null };
  }

  const lookup = await lookUp(cpeName);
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
 * time, which Advisories cover each. A lookup never rejects: one that could
 * not be made is recorded as unavailable.
 */
export const examineServerSoftware = async (
  observations: Observation[],
  lookUp: NvdAdvisoryLookup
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
