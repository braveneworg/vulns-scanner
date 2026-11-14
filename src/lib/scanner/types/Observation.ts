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
  /** Policies the page declares with `<meta http-equiv="Content-Security-Policy">`. */
  metaContentSecurityPolicies: string[];
  /** Addresses of the scripts the page loaded from files, as the browser resolved them. */
  scriptAddresses: string[];
  /** What the running page answered for the expressions the scan asked it to evaluate. Unanswered ones are absent. */
  runtimeValues: RuntimeValue[];
  /** Libraries recognised inside the page's script files, for the patterns the scan asked the browser to look for. */
  contentMatches: ContentMatch[];
  /** Script files that were too large or took too long to look inside. */
  unexaminedScripts: string[];
  /** Where the page's links point, as absolute addresses, in document order. */
  links: string[];
  /** Why the browser distrusted the certificate, or null when it was trusted. */
  certificateProblem: string | null;
  /** True when HTTPS was tried first for this page and the Target did not offer it. */
  httpsUnavailable: boolean;
}
