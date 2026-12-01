/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import type { SecretPattern } from '@/lib/scanner/types/SecretPattern';

/**
 * The kinds of secret the scan looks for inside script files and the page's
 * own HTML. Each is a credential with a fixed, recognisable shape that has no
 * business in code sent to browsers. Keys that are public by design are left out on purpose:
 * Google API keys and Stripe publishable keys appear in most sites that use
 * those services, and flagging them would bury the real ones. So are shapes
 * that ordinary text shares: a pattern that needs the words around it to tell
 * a credential from a hash does not belong here.
 *
 * The patterns are handed to the browser, which does the matching and reports
 * only a kind and a masked beginning. They run over text the Target controls,
 * so every repetition in them is bounded and none is nested.
 */
export const SECRET_PATTERNS: readonly SecretPattern[] = [
  { kind: 'AWS access key', source: String.raw`\bAKIA[0-9A-Z]{16}\b` },
  { kind: 'Private key', source: String.raw`-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----` },
  { kind: 'GitHub token', source: String.raw`\bgh[pousr]_[A-Za-z0-9]{36,255}\b` },
  { kind: 'GitLab token', source: String.raw`\bglpat-[A-Za-z0-9_-]{20,64}` },
  { kind: 'npm token', source: String.raw`\bnpm_[A-Za-z0-9]{36}\b` },
  { kind: 'Slack token', source: String.raw`\bxox[baprs]-[A-Za-z0-9-]{10,250}\b` },
  // Whoever holds a webhook address can post to the channel behind it.
  {
    kind: 'Slack webhook address',
    source: String.raw`https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24}`,
  },
  {
    kind: 'Discord webhook address',
    source: String.raw`https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,70}`,
  },
  { kind: 'Telegram bot token', source: String.raw`\b\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])` },
  // Restricted keys (rk_) are secret too; publishable (pk_) and test keys are not.
  { kind: 'Stripe live secret key', source: String.raw`\b[sr]k_live_[0-9A-Za-z]{24,250}\b` },
  { kind: 'Shopify access token', source: String.raw`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b` },
  { kind: 'Google OAuth client secret', source: String.raw`\bGOCSPX-[A-Za-z0-9_-]{28}` },
  { kind: 'SendGrid API key', source: String.raw`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}` },
  // Every OpenAI key carries the same marker in its middle, whatever it starts with.
  { kind: 'OpenAI API key', source: String.raw`\bsk-[A-Za-z0-9_-]{20,200}T3BlbkFJ[A-Za-z0-9_-]{20,200}` },
  { kind: 'Anthropic API key', source: String.raw`\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,200}` },
  { kind: 'DigitalOcean token', source: String.raw`\bdo[por]_v1_[a-f0-9]{64}\b` },
  {
    kind: 'Azure storage account key',
    source: String.raw`DefaultEndpointsProtocol=https?;AccountName=[^;\s]{1,64};AccountKey=[A-Za-z0-9+/=]{60,100}`,
  },
  // A user name and a password written into the address. One built from variables has no host to match.
  {
    kind: 'Database address with a password',
    source: String.raw`\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^\s:/@"'\x60<>]{1,64}:[^\s@/"'\x60<>]{1,128}@[A-Za-z0-9][A-Za-z0-9.-]{0,252}`,
  },
];
