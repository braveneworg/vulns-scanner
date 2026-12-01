/* Copyright (c) 2026 Michaux Kelley
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * Text the shipped patterns must and must not recognise. It is kept here,
 * apart from any one spec, because the patterns are compiled twice: by the
 * Node the specs run on and by the Chromium a scan runs in. Both are held to
 * these samples.
 */

/** A label for each sample (for a secret, its kind) and the text itself. */
export type PatternSamples = readonly (readonly [label: string, text: string])[];

// Every sample is assembled at run time, so no credential-shaped text sits in this file.
const join = (...parts: string[]): string => parts.join('');

/** A kind of secret and one text of that kind. */
export const SECRET_SAMPLES: PatternSamples = [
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
  ['Discord webhook address', join('https://discord', '.com/api/webhooks/', '1'.repeat(18), '/', 'a1B2c3D4'.repeat(8))],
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
];

/** Text that looks something like a secret and is none. */
export const NOT_SECRETS: PatternSamples = [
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
];

/** Code that writes text an attacker can choose into the page as HTML, or runs it. */
export const ADDRESS_INTO_PAGE_SAMPLES: PatternSamples = [
  ['document.write of the address', `document.write("<a href='" + location.href + "'>Share</a>");`],
  ['document.writeln of the referrer', 'document.writeln(document.referrer)'],
  [
    'document.write building a script tag from the query',
    `document.write('<scr'+'ipt src="'+document.location.search.split("src=")[1]+'"></scr'+'ipt>')`,
  ],
  ['innerHTML from the decoded query', 'el.innerHTML = "Results for " + decodeURIComponent(location.search.slice(3));'],
  ['innerHTML from the unescaped fragment, minified', 'e.innerHTML=unescape(window.location.hash.substring(1))'],
  ['innerHTML appended to', 'node.innerHTML += location.hash;'],
  ['outerHTML from the document address', 'box.outerHTML = document.URL;'],
  ['insertAdjacentHTML of the fragment', 'list.insertAdjacentHTML("beforeend", location.hash.slice(1));'],
  ['eval of the fragment', 'eval(location.hash.slice(1))'],
  ['window.eval of the query', 'window.eval(decodeURIComponent(location.search.substr(1)))'],
  ['a function built from the fragment', 'new Function(location.hash.slice(1))()'],
  ['jQuery html() of the window name', '$("#greeting").html("Hello " + window.name);'],
  ['an inline handler in the page’s HTML', '<a href="#" onclick="document.write(location.hash)">'],
  ['the address of the top window', 'frame.innerHTML = top.location.href'],
];

/** Code that looks something like that and is harmless, or is too far from certain to report. */
export const NOT_ADDRESS_INTO_PAGE: PatternSamples = [
  [
    'an address encoded on the way',
    `document.write('<img src="//stats.example.net/p?u=' + encodeURIComponent(location.href) + '">');`,
  ],
  ['an address encoded further out', 'el.innerHTML = encodeURI(String(document.URL));'],
  ['a referrer passed through escape', `document.write("<img src='/t?r=" + escape(document.referrer) + "'>");`],
  ['text that is sanitised first', 'el.innerHTML = DOMPurify.sanitize(decodeURIComponent(location.hash));'],
  ['text that is HTML-escaped first', 'el.innerHTML = escapeHtml(location.search);'],
  ['text that is escaped by a function named the other way round', 'el.innerHTML = htmlEscape(location.search);'],
  ['text passed through a Sanitizer', 'el.innerHTML = new Sanitizer().sanitizeFor("div", location.hash);'],
  ['the next statement', 'el.innerHTML = html; var address = location.href;'],
  ['the next expression of a minified chain', 'e.innerHTML="",n=location.href'],
  ['a later block', 'el.innerHTML = html; if (debug) { track(location.search) }'],
  ['the end of one function and the start of another', 'x.innerHTML=a}function r(){return location.hash}'],
  ['a sink that does not parse HTML', 'el.textContent = location.hash;'],
  ['an address that is only compared', 'el.innerHTML = location.hash === "#about" ? about : home;'],
  ['an address that is only measured', 'el.innerHTML = location.hash.length > 1 ? detail : list;'],
  ['an address that is only searched', 'el.innerHTML = location.search.includes("debug") ? panel : "";'],
  ['an address that is assigned, not read', 'el.innerHTML = ready && (location.hash = "top")'],
  ['HTML that is compared, not written', 'if (el.innerHTML == location.hash) { return; }'],
  ['a method that is merely called eval', 'sandbox.eval(location.hash)'],
  ['a function whose name ends in eval', 'retrieval(location.hash)'],
  ['html() read rather than written', 'var old = $("#box").html() + location.hash;'],
  ['a router’s location, which is not the window’s', 'el.innerHTML = props.location.search;'],
  ['a name that only starts like the window name', 'el.innerHTML = window.nameOfTheGame;'],
  ['a property that only starts like the address', 'el.innerHTML = document.URLUnencoded;'],
  ['an address a long way after the write', `el.innerHTML = ${'a + '.repeat(40)}location.hash;`],
  ['ordinary code', 'function render(html) { el.innerHTML = html; }'],
];

/** Code that keeps a sign-in token or a password in web storage. */
export const STORED_CREDENTIAL_SAMPLES: PatternSamples = [
  ['an access token', 'localStorage.setItem("access_token", response.token)'],
  ['a token read back', 'headers.Authorization = "Bearer " + localStorage.getItem("token");'],
  ['a camel-case name', `window.localStorage.setItem('authToken', t)`],
  ['a JWT in session storage', 'sessionStorage.setItem("jwt", data.jwt)'],
  ['a name in a template string', 'localStorage.setItem(`refresh-token`, r)'],
  ['a longer name around the words', 'localStorage.setItem("myapp.user_token.v2", t)'],
  ['a password', 'localStorage.setItem("user_password", p)'],
  ['a client secret', 'sessionStorage.setItem("client_secret", s)'],
  ['a name in capitals', 'localStorage.setItem("ACCESS_TOKEN", t)'],
  ['a property assignment', 'localStorage.token=e'],
  ['a property assignment with a camel-case name', 'sessionStorage.accessToken = a;'],
  ['a bracket assignment', 'localStorage["id_token"] = idToken;'],
];

/** Code that uses web storage for something that is neither. */
export const NOT_STORED_CREDENTIALS: PatternSamples = [
  ['a preference', 'localStorage.setItem("theme", "dark")'],
  // Anti-forgery tokens are meant to be read by the page's own script.
  ['an anti-forgery token', 'localStorage.setItem("csrf_token", t)'],
  ['a push-notification token', 'localStorage.setItem("push_token", t)'],
  ['a name that only contains the words', 'localStorage.setItem("invalid_token_count", 3)'],
  ['a name that only starts like token', 'localStorage.setItem("tokenizer_cache", c)'],
  ['a key held in a variable', 'sessionStorage.setItem(key, value)'],
  ['a property that only starts like token', 'localStorage.tokenExpiry = at;'],
  ['a property that is compared, not assigned', 'if (localStorage.token === undefined) { signIn(); }'],
  ['a token kept somewhere else', 'cache.setItem("access_token", t)'],
];
