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
    ['GitLab token', join('gl', 'pat-', 'a1B2c3D4e5'.repeat(2))],
    ['npm token', join('np', 'm_', 'a1B2c3'.repeat(6))],
    ['Slack token', join('xo', 'xb-', '1234567890-', 'abcdefghij')],
    [
      'Slack webhook address',
      join('https://hooks.slack', '.com/services/T', '0'.repeat(9), '/B', '1'.repeat(9), '/', 'a1B2'.repeat(6)),
    ],
    [
      'Discord webhook address',
      join('https://discord', '.com/api/webhooks/', '1'.repeat(18), '/', 'a1B2c3D4'.repeat(8)),
    ],
    [
      'Discord webhook address',
      join('https://discordapp', '.com/api/webhooks/', '1'.repeat(18), '/', 'a1B2c3D4'.repeat(8)),
    ],
    ['Telegram bot token', join('123456789', ':AA', 'a1B2c3D4e5F'.repeat(3))],
    ['Stripe live secret key', join('sk_', 'live_', 'a1B2c3D4'.repeat(3))],
    ['Stripe live secret key', join('rk_', 'live_', 'a1B2c3D4'.repeat(3))],
    ['Shopify access token', join('shp', 'at_', 'a1b2c3d4'.repeat(4))],
    ['Google OAuth client secret', join('GOC', 'SPX-', 'a1B2c3D4e5F6g7'.repeat(2))],
    ['SendGrid API key', join('SG', '.', 'a'.repeat(22), '.', 'b'.repeat(43))],
    ['OpenAI API key', join('sk-', 'a1B2'.repeat(5), 'T3Blbk', 'FJ', 'c3D4'.repeat(5))],
    ['OpenAI API key', join('sk-', 'proj-', 'a1B2'.repeat(6), 'T3Blbk', 'FJ', 'c3D4'.repeat(6))],
    ['Anthropic API key', join('sk-', 'ant-', 'api03-', 'a1B2c3D4'.repeat(11))],
    ['DigitalOcean token', join('do', 'p_v1_', 'a1b2c3d4'.repeat(8))],
    [
      'Azure storage account key',
      join('DefaultEndpointsProtocol=https;AccountName=shop;', 'AccountKey=', 'a1B2c3D4'.repeat(11)),
    ],
    ['Database address with a password', join('postgres', '://app:', 'hunter2', '@db.example.com:5432/shop')],
    ['Database address with a password', join('mongodb+srv', '://app:', 'hunter2', '@cluster0.example.net/shop')],
  ])('recognises a %s', (kind, sample) => {
    expect(kindsIn(`var config = { value: "${sample}" };`)).toEqual([kind]);
  });

  it.each([
    ['a public key block', join('-----BEGIN ', 'PUBLIC KEY-----')],
    ['a Stripe publishable key', join('pk_', 'live_', 'a1B2c3D4'.repeat(3))],
    ['a Stripe test key', join('sk_', 'test_', 'a1B2c3D4'.repeat(3))],
    ['a word that merely starts like an AWS key', join('AK', 'IA', 'short')],
    ['ordinary code', 'function token(session) { return session.id; }'],
    // Public by design: it is in every page that uses a Google service.
    ['a Google API key', join('AI', 'za', 'Sy', 'a1B2c3D4e5F'.repeat(3))],
    ['a database address with no password', 'mongodb://localhost:27017/shop'],
    ['a database address built from variables', 'postgres://${user}:${password}@${host}/shop'],
    ['the address Slack webhooks start with', 'https://hooks.slack.com/services/'],
    ['a Discord webhook address with no token', join('https://discord', '.com/api/webhooks/', '1'.repeat(18))],
    ['a short word after sk-', 'class="sk-spinner sk-learn-more"'],
    ['a time written with a colon', 'updated 1234567890:AAbc'],
    ['a SendGrid-like name', 'SG.fn.init'],
    ['a short hash after shpat_', join('shp', 'at_', 'a1b2c3')],
  ])('does not mistake %s for a secret', (_description, sample) => {
    expect(kindsIn(sample)).toEqual([]);
  });

  it('gives every kind a distinct name', () => {
    const kinds = SECRET_PATTERNS.map(({ kind }) => kind);

    expect(new Set(kinds).size).toBe(kinds.length);
  });
});
