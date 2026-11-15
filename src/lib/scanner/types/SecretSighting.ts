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
