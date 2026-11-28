import type { ComponentNvdLookup, DetectedComponent } from '@/lib/scanner/types/DetectedComponent';
import { LOOKUP_UNAVAILABLE, type NvdAdvisoryLookup } from '@/lib/scanner/types/NvdLookup';

import { cpeNameOf } from './nvd-names';

const NOT_KNOWN: ComponentNvdLookup = { status: 'not-known' };

const lookUpOne = async (component: DetectedComponent, lookUp: NvdAdvisoryLookup): Promise<DetectedComponent> => {
  const cpeName = cpeNameOf(component);

  if (cpeName === null) {
    return { ...component, nvd: NOT_KNOWN };
  }

  // A lookup that fails is a gap in coverage, never a failed scan.
  const nvd = await lookUp(cpeName).catch(() => LOOKUP_UNAVAILABLE);
  const earlier = component.nvd;

  return { ...component, nvd: nvd.status === 'unavailable' && earlier?.status === 'found' ? earlier : nvd };
};

/**
 * Asks the NVD which Advisories it lists for each Detected Component it has a
 * name for, and records the answer on the component. Only the product and
 * version are sent. Lookups run one after another because the service behind
 * them is rate-limited.
 *
 * A re-check asks again about components a scan already looked up. An answer
 * the NVD cannot give now does not replace one it gave before: the earlier
 * answer stands, with its own date.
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
