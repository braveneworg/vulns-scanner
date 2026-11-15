import type { PageLoader } from './PageLoader';
import type { PlainHttpBehaviour } from './PlainHttpBehaviour';
import type { RobotsFile } from './RobotsFile';

/** Everything a scan asks of the headless browser. */
export interface ScanBrowser {
  loadPage: PageLoader;
  /** The single permitted request to a path nothing linked to (ADR 0001). */
  readRobotsFile: (target: string) => Promise<RobotsFile>;
  /** Whether a plain-HTTP request for the Target's front page is sent on to HTTPS. */
  checkPlainHttp: (target: string) => Promise<PlainHttpBehaviour>;
}
