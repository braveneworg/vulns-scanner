/**
 * A secret found in the code a Target served. Only its kind and a masked
 * fragment are ever recorded: the secret itself never leaves the browser.
 */
export interface SecretSighting {
  kind: string;
  /** The first few characters, then an ellipsis. */
  masked: string;
  /** The script file it was in, or null when it was in the page's own HTML: an inline script, a comment or an attribute. */
  scriptAddress: string | null;
}
