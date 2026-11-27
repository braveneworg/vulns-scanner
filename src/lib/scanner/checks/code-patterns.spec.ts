import type { CodePattern } from '@/lib/scanner/types/CodePattern';

import { ADDRESS_INTO_PAGE, CODE_PATTERNS, STORED_CREDENTIAL } from './code-patterns';

/** Builds a pattern the way the browser does: letter case matters unless the pattern says otherwise. */
const compile = ({ source, ignoreCase = false }: CodePattern): RegExp => new RegExp(source, ignoreCase ? 'i' : '');

/** The kinds of unsafe code a sample is recognised as, each once. */
const kindsIn = (text: string): string[] => [
  ...new Set(CODE_PATTERNS.filter((pattern) => compile(pattern).test(text)).map(({ kind }) => kind)),
];

describe('CODE_PATTERNS', () => {
  describe('text an attacker can choose, written into the page or run as code', () => {
    it.each([
      ['document.write of the address', `document.write("<a href='" + location.href + "'>Share</a>");`],
      ['document.writeln of the referrer', 'document.writeln(document.referrer)'],
      [
        'document.write building a script tag from the query',
        `document.write('<scr'+'ipt src="'+document.location.search.split("src=")[1]+'"></scr'+'ipt>')`,
      ],
      [
        'innerHTML from the decoded query',
        'el.innerHTML = "Results for " + decodeURIComponent(location.search.slice(3));',
      ],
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
    ])('recognises %s', (_description, code) => {
      expect(kindsIn(code)).toEqual([ADDRESS_INTO_PAGE]);
    });

    it.each([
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
    ])('does not mistake %s for one', (_description, code) => {
      expect(kindsIn(code)).toEqual([]);
    });
  });

  describe('a sign-in token or password kept in web storage', () => {
    it.each([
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
    ])('recognises %s', (_description, code) => {
      expect(kindsIn(code)).toEqual([STORED_CREDENTIAL]);
    });

    it.each([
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
    ])('does not mistake %s for one', (_description, code) => {
      expect(kindsIn(code)).toEqual([]);
    });
  });

  it('holds only patterns that compile', () => {
    expect(CODE_PATTERNS.map((pattern) => compile(pattern) instanceof RegExp)).not.toContain(false);
  });

  // An inline (?i:…) group matched in the scan's Chromium and silently did not in Node. See docs/lessons/browser/.
  it('never relies on an inline case-insensitive group', () => {
    expect(CODE_PATTERNS.filter(({ source }) => source.includes('(?i'))).toEqual([]);
  });
});
