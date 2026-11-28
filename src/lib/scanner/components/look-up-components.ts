import type { ComponentNvdLookup, DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import { LOOKUP_UNAVAILABLE, type NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';

import { cpeNameOf } from './nvd-names';

const NOT_KNOWN: ComponentNvdLookup = { status: 'not-known' };

const lookUpOne = async (component: DetectedComponent, lookUp: NvdAdvisoryLookup): Promise<DetectedComponent> => {
  const cpeName = cpeNameOf(component);
  // A lookup that fails is a gap in coverage, never a failed scan.
  const nvd = cpeName === null ? NOT_KNOWN : await lookUp(cpeName).catch(() => LOOKUP_UNAVAILABLE);

  return { ...component, nvd };
};

/**
 * Asks the NVD which Advisories it lists for each Detected Component it has a
 * name for, and records the answer on the component. Only the product and
 * version are sent. Lookups run one after another because the service behind
 * them is rate-limited.
 */
export const lookUpComponents = async (
  components: DetectedComponent[],
  lookUp: NvdAdvisoryLookup
): Promise<DetectedComponent[]> => {
  const looked: DetectedComponent[] = [];

  for (const component of components) {
    looked.push(await lookUpOne(component, lookUp));
  }

  return looked;
};
