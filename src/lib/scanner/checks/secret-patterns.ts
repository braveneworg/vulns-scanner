import type { SecretPattern } from '@/lib/scanner/types/SecretPattern';

/**
 * The kinds of secret the scan looks for inside script files and inline scripts. Each is a
 * credential with a fixed, recognisable shape that has no business in code
 * sent to browsers. Keys that are public by design are left out on purpose:
 * Google API keys and Stripe publishable keys appear in most sites that use
 * those services, and flagging them would bury the real ones.
 *
 * The patterns are handed to the browser, which does the matching and reports
 * only a kind and a masked beginning.
 */
export const SECRET_PATTERNS: readonly SecretPattern[] = [
  { kind: 'AWS access key', source: String.raw`\bAKIA[0-9A-Z]{16}\b` },
  { kind: 'Private key', source: String.raw`-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----` },
  { kind: 'GitHub token', source: String.raw`\bgh[pousr]_[A-Za-z0-9]{36,255}\b` },
  { kind: 'Slack token', source: String.raw`\bxox[baprs]-[A-Za-z0-9-]{10,250}\b` },
  { kind: 'Stripe live secret key', source: String.raw`\bsk_live_[0-9A-Za-z]{24,250}\b` },
];
