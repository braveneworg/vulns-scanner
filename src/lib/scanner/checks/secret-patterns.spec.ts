import { SECRET_PATTERNS } from './secret-patterns';

/** The kinds of secret each sample is recognised as. */
const kindsIn = (text: string): string[] =>
  SECRET_PATTERNS.filter(({ source }) => new RegExp(source).test(text)).map(({ kind }) => kind);

// Every sample is assembled at run time, so no credential-shaped text sits in this file.
const join = (...parts: string[]): string => parts.join('');

describe('SECRET_PATTERNS', () => {
  it.each([
    ['AWS access key', join('AK', 'IA', 'Q'.repeat(16))],
    ['Private key', join('-----BEGIN RSA ', 'PRIVATE KEY-----')],
    ['Private key', join('-----BEGIN ', 'PRIVATE KEY-----')],
    ['Private key', join('-----BEGIN OPENSSH ', 'PRIVATE KEY-----')],
    ['GitHub token', join('gh', 'p_', 'a1B2'.repeat(9))],
    ['Slack token', join('xo', 'xb-', '1234567890-', 'abcdefghij')],
    ['Stripe live secret key', join('sk_', 'live_', 'a1B2c3D4'.repeat(3))],
  ])('recognises a %s', (kind, sample) => {
    expect(kindsIn(`var config = { value: "${sample}" };`)).toEqual([kind]);
  });

  it.each([
    ['a public key block', join('-----BEGIN ', 'PUBLIC KEY-----')],
    ['a Stripe publishable key', join('pk_', 'live_', 'a1B2c3D4'.repeat(3))],
    ['a Stripe test key', join('sk_', 'test_', 'a1B2c3D4'.repeat(3))],
    ['a word that merely starts like an AWS key', join('AK', 'IA', 'short')],
    ['ordinary code', 'function token(session) { return session.id; }'],
  ])('does not mistake %s for a secret', (_description, sample) => {
    expect(kindsIn(sample)).toEqual([]);
  });

  it('gives every kind a distinct name', () => {
    const kinds = SECRET_PATTERNS.map(({ kind }) => kind);

    expect(new Set(kinds).size).toBe(kinds.length);
  });
});
