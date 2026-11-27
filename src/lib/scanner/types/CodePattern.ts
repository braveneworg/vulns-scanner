/** A kind of unsafe code and the regular-expression source that recognises one way of writing it. */
export interface CodePattern {
  kind: string;
  source: string;
  /** True when letter case does not matter anywhere in the pattern. Left out, it matters. */
  ignoreCase?: boolean;
}
