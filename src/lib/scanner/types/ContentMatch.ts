/** Recognisable text of a library found inside a script file, reported by the pattern that found it. */
export interface ContentMatch {
  pattern: string;
  version: string;
  scriptAddress: string;
}
