export interface ResponseHeader {
  name: string;
  value: string;
}

/** Recognisable text of a library found inside a script file, reported by the pattern that found it. */
export interface ContentMatch {
  pattern: string;
  version: string;
  scriptAddress: string;
}

/**
 * A secret found in a script. Only its kind and a masked fragment are ever
 * recorded: the secret itself never leaves the browser.
 */
export interface SecretSighting {
  kind: string;
  /** The first few characters, then an ellipsis. */
  masked: string;
  /** The script file it was in, or null when it was in a script written into the page itself. */
  scriptAddress: string | null;
}

/**
 * What the Target does with a plain-HTTP request for its front page. Recorded
 * on the entry page only; every other Observation says `not-checked`.
 */
export type PlainHttpBehaviour = 'redirects-to-https' | 'served-over-http' | 'unknown' | 'not-checked';

export interface RuntimeValue {
  expression: string;
  value: string;
}

/**
 * The record of everything a scan saw while loading one Scanned Page. Checks
 * examine Observations, never the live Target (ADR 0003). Every string in here
 * was supplied by the Target and is untrusted.
 */
export interface Observation {
  /** The page's address after redirects. */
  pageAddress: string;
  statusCode: number;
  /** Headers of the page's own response. A name may repeat. */
  responseHeaders: ResponseHeader[];
  /**
   * Set-Cookie values of the redirects that led to the page, for the hops on
   * the page's own origin. The page's own are in `responseHeaders`.
   */
  redirectSetCookies: string[];
  /** Policies the page declares with `<meta http-equiv="Content-Security-Policy">`. */
  metaContentSecurityPolicies: string[];
  /** Addresses of the scripts the page loaded from files, as the browser resolved them. */
  scriptAddresses: string[];
  /** What the running page answered for the expressions the scan asked it to evaluate. Unanswered ones are absent. */
  runtimeValues: RuntimeValue[];
  /** Libraries recognised inside the page's script files, for the patterns the scan asked the browser to look for. */
  contentMatches: ContentMatch[];
  /**
   * Script files that were too large or took too long to look inside. The
   * page's own address stands for its inline scripts when those were.
   */
  unexaminedScripts: string[];
  /** Secrets recognised inside the page's script files and inline scripts, masked. */
  secretSightings: SecretSighting[];
  /** Script files that end by pointing to a source map. */
  sourceMapScripts: string[];
  /** Addresses of scripts loaded from files with no `integrity` attribute. */
  scriptsLackingIntegrity: string[];
  /** Where each form on the page submits to, as the browser resolved it. */
  formActions: string[];
  hasPasswordField: boolean;
  /** The text a visitor sees on the page, cut off at a fixed length. */
  visibleText: string;
  plainHttp: PlainHttpBehaviour;
  /** Where the page's links point, as absolute addresses, in document order. */
  links: string[];
  /** Why the browser distrusted the certificate, or null when it was trusted. */
  certificateProblem: string | null;
  /** True when HTTPS was tried first for this page and the Target did not offer it. */
  httpsUnavailable: boolean;
}
