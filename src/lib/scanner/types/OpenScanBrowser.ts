import type { BrowserSearch } from './BrowserSearch';
import type { ScanBrowser } from './ScanBrowser';

/** A browser opened for one scan, which the scan closes when it ends. */
export interface OpenedScanBrowser extends ScanBrowser {
  /**
   * Closes the browser, abandoning any page it is loading. A cancelled scan
   * closes it at once and again as it ends, so closing one already closed
   * must do no harm.
   */
  close: () => Promise<void>;
}

/**
 * Opens a browser for one scan, told what to look for in every page. It
 * rejects when no browser can be opened.
 */
export type OpenScanBrowser = (search: BrowserSearch) => Promise<OpenedScanBrowser>;
