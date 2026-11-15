/** Server software a Target announced, and what came of asking the NVD about it. */
export interface ServerSoftwareRecord {
  product: string;
  version: string;
  /** The distribution the banner named, whose packages are patched without a version change. */
  distribution: string | null;
  /**
   * `advisories`: the NVD lists some. `none`: it lists none. `unavailable`: it
   * could not be asked. `not-known`: the scanner has no NVD name for the product.
   */
  lookup: 'advisories' | 'none' | 'unavailable' | 'not-known';
  /** ISO 8601 time the NVD's answer was obtained, or null when there was none. */
  lookedUpAt: string | null;
}
