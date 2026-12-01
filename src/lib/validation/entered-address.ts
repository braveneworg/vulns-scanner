/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import { z } from 'zod';

/**
 * The one place an Entered Address is validated (ADR 0002). Private and
 * loopback addresses are accepted on purpose: the tool is local and
 * single-user. If it is ever deployed where others can reach it, the block on
 * private, loopback and link-local addresses belongs here.
 */

const MAX_ENTERED_ADDRESS_LENGTH = 2048;
const ALLOWED_PROTOCOLS: readonly string[] = ['http:', 'https:'];

const EXPLICIT_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
/** `localhost:3000` and `example.com:8080/x` are a host and a port, not a scheme. */
const HOST_WITH_PORT = /^[^/?#:]+:\d{1,5}(?:[/?#]|$)/;
/** `mailto:a@b.co`, `javascript:…`, `data:…` — a scheme written without `//`. */
const BARE_SCHEME = /^[a-z][a-z0-9+.-]*:/i;

const MESSAGES = {
  empty: 'Enter a web address, for example example.com.',
  tooLong: `That address is too long (the limit is ${MAX_ENTERED_ADDRESS_LENGTH} characters).`,
  unsupportedScheme: 'Only http and https addresses can be scanned.',
  invalid: 'That is not a valid web address.',
  credentials: 'Remove the user name or password from the address.',
} as const;

export interface EntryAddresses {
  /** What the user typed, trimmed. Shown in the Report beside the Target. */
  enteredAddress: string;
  /** Entry-page addresses to try, in order. HTTPS comes first when no scheme was typed. */
  candidates: string[];
  schemeTyped: boolean;
}

export type EnteredAddressResult = { success: true; data: EntryAddresses } | { success: false; error: string };

const refuse = (error: string): EnteredAddressResult => ({ success: false, error });

const toEntryAddress = (text: string): EnteredAddressResult | string => {
  if (!URL.canParse(text)) {
    return refuse(MESSAGES.invalid);
  }

  const address = new URL(text);

  if (!ALLOWED_PROTOCOLS.includes(address.protocol)) {
    return refuse(MESSAGES.unsupportedScheme);
  }

  if (address.username !== '' || address.password !== '') {
    return refuse(MESSAGES.credentials);
  }

  address.hash = '';

  return address.href;
};

const withScheme = (text: string): string[] | null => {
  if (EXPLICIT_SCHEME.test(text)) {
    return [text];
  }

  if (BARE_SCHEME.test(text) && !HOST_WITH_PORT.test(text)) {
    return null;
  }

  return [`https://${text}`, `http://${text}`];
};

/**
 * Turns what the user typed into the entry-page addresses a scan should try.
 * Anything that is not HTTP or HTTPS is refused here, before a browser is
 * involved.
 */
export const parseEnteredAddress = (input: unknown): EnteredAddressResult => {
  const enteredAddress = typeof input === 'string' ? input.trim() : '';

  if (enteredAddress === '') {
    return refuse(MESSAGES.empty);
  }

  if (enteredAddress.length > MAX_ENTERED_ADDRESS_LENGTH) {
    return refuse(MESSAGES.tooLong);
  }

  const attempts = withScheme(enteredAddress);

  if (attempts === null) {
    return refuse(MESSAGES.unsupportedScheme);
  }

  const candidates: string[] = [];

  for (const attempt of attempts) {
    const entryAddress = toEntryAddress(attempt);

    if (typeof entryAddress !== 'string') {
      return entryAddress;
    }

    candidates.push(entryAddress);
  }

  return { success: true, data: { enteredAddress, candidates, schemeTyped: attempts.length === 1 } };
};

/** Zod schema for the address field; its message is the refusal reason. */
export const enteredAddressSchema = z.string().superRefine((value, context) => {
  const result = parseEnteredAddress(value);

  if (!result.success) {
    context.addIssue({ code: 'custom', message: result.error });
  }
});

export const scanFormSchema = z.object({ enteredAddress: enteredAddressSchema });

/**
 * The shape of what the start-scan Server Action is called with. Only the
 * shape: the action parses the address itself, to answer with the reason.
 */
export const startScanInputSchema = z.object({ enteredAddress: z.string() });

export type ScanFormValues = z.infer<typeof scanFormSchema>;
