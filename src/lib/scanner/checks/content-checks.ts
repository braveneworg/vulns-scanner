import type { Check } from '@/lib/scanner/types/Check';
import type { Observation } from '@/lib/scanner/types/Observation';

/**
 * Signs that a page is showing visitors the inside of the application. Each
 * names what it is; the page's own text never becomes evidence, because an
 * error page can carry paths, queries and credentials.
 */
const ERROR_SIGNS: readonly (readonly [string, RegExp])[] = [
  ['a Python traceback', /Traceback \(most recent call last\)/],
  ['a PHP error with a file path', /(?:Fatal error|Parse error|Warning|Notice): [^\n]{1,300} on line \d+/],
  ['a database error', /SQLSTATE\[\w+\]|You have an error in your SQL syntax|ORA-\d{5}/],
  ['a Java stack trace', /\bat [\w.$]{1,200}\([\w$]{1,100}\.java:\d+\)/],
  ['a .NET error page', /Server Error in '[^\n']{0,100}' Application|System\.\w{1,60}Exception/],
  ['a Django debug page', /you have DEBUG = True/],
  ['a server-side JavaScript stack trace', /\bat [^\n(]{1,100}\(\/[^\n)]{1,300}:\d+:\d+\)/],
];

const isHttp = (address: string): boolean => address.startsWith('http:');

const orNull = (evidence: string[]): string[] | null => (evidence.length > 0 ? evidence : null);

const examineErrorDetails = ({ visibleText }: Observation): string[] | null =>
  orNull(ERROR_SIGNS.filter(([, sign]) => sign.test(visibleText)).map(([label]) => `The page shows ${label}.`));

const examineScriptIntegrity = ({ pageAddress, scriptsLackingIntegrity }: Observation): string[] | null => {
  const target = new URL(pageAddress).origin;

  // The Target's own scripts are covered by its own deployment; a hash matters for code someone else can change.
  return orNull(
    scriptsLackingIntegrity.filter((address) => URL.canParse(address) && new URL(address).origin !== target)
  );
};

/**
 * Domains known to have served malicious code to the visitors of pages that
 * loaded scripts from them: polyfill.io after it changed hands in 2024, the
 * CDNs traced to the same operator, and the domains their code fetched more
 * from. They are the ones the Retire.js repository lists as backdoored, kept
 * here as domains because its patterns match only the bare name over HTTPS
 * and the scripts were served from `cdn.` hosts.
 */
const COMPROMISED_SOURCES: readonly string[] = [
  'polyfill.io',
  'bootcdn.net',
  'bootcss.com',
  'staticfile.net',
  'staticfile.org',
  'googie-anaiytics.com',
  'kuurza.com',
  'unionadjs.com',
  'xhsbpza.com',
  'union.macoms.la',
  'newcrbpc.com',
];

/** True for a script served by one of those domains or by any name under one. */
const isFromCompromisedSource = (address: string): boolean => {
  if (!URL.canParse(address)) {
    return false;
  }

  const { hostname } = new URL(address);

  return COMPROMISED_SOURCES.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
};

export const CONTENT_CHECKS: Check[] = [
  {
    id: 'secret-in-served-code',
    area: 'Page content',
    title: 'Secret in served code',
    severity: 'High',
    explanation:
      'Code the Target serves to every visitor — a script file, or a script, comment or attribute in the page’s own HTML — contains what looks like a credential. Anyone can read it and use it. Only its kind and first characters are shown here.',
    remediation:
      'Revoke the credential now, issue a new one, and keep it on the server instead of in code sent to browsers.',
    examine: ({ secretSightings }) =>
      orNull(
        secretSightings.map(
          ({ kind, masked, scriptAddress }) =>
            `${kind} beginning ${masked} in ${scriptAddress ?? 'the page’s own HTML'}`
        )
      ),
  },
  {
    id: 'script-from-compromised-source',
    area: 'Page content',
    title: 'Script loaded from a compromised source',
    severity: 'High',
    explanation:
      'The page runs a script from a domain known to have served malicious code to the visitors of pages that loaded scripts from it. Whoever controls that domain controls code that runs in this page.',
    remediation: 'Remove the script, or serve a reviewed copy of it from the Target’s own origin.',
    examine: ({ scriptAddresses }) => orNull([...new Set(scriptAddresses.filter(isFromCompromisedSource))]),
  },
  {
    id: 'form-submits-over-http',
    area: 'Page content',
    title: 'Form submits over HTTP',
    severity: 'High',
    explanation: 'A form on the page sends what the visitor types to an HTTP address, where it can be read in transit.',
    remediation: 'Point every form at an HTTPS address.',
    examine: ({ formActions }) => orNull([...new Set(formActions.filter(isHttp))]),
  },
  {
    id: 'password-field-over-http',
    area: 'Page content',
    title: 'Password field on a page served over HTTP',
    severity: 'High',
    explanation:
      'The page asks for a password but was itself served over HTTP, so the page can be altered in transit to send the password anywhere.',
    remediation: 'Serve every page that asks for a password over HTTPS.',
    examine: ({ pageAddress, hasPasswordField }) => (hasPasswordField && isHttp(pageAddress) ? [] : null),
  },
  {
    id: 'password-form-uses-get',
    area: 'Page content',
    title: 'Password form submits with GET',
    severity: 'Medium',
    explanation:
      'A form that asks for a password is set to submit with GET, which puts what the visitor types into the address. Addresses are kept in browser history and server logs, and can be passed on to other origins.',
    remediation: 'Submit every form that carries a password with POST.',
    examine: ({ passwordFormsUsingGet }) => orNull([...new Set(passwordFormsUsingGet)]),
  },
  {
    id: 'error-details-shown',
    area: 'Page content',
    title: 'Error details or stack trace shown',
    severity: 'Medium',
    explanation:
      'The page shows visitors an internal error. Messages like this reveal file paths, software and query structure that help an attacker.',
    remediation: 'Turn off debug output in production and show visitors a plain error page.',
    examine: examineErrorDetails,
  },
  {
    id: 'third-party-script-without-integrity',
    area: 'Page content',
    title: 'Third-party script without an integrity hash',
    severity: 'Low',
    explanation:
      'The page runs a script from another origin without an integrity hash, so if that origin is compromised or changes the file, the new code runs on this page unchecked.',
    remediation:
      'Add an integrity attribute (Subresource Integrity) to scripts loaded from other origins, or host them yourself.',
    examine: examineScriptIntegrity,
  },
  {
    id: 'source-map-exposed',
    area: 'Page content',
    title: 'Source map exposed',
    severity: 'Low',
    explanation:
      'A script ends by pointing to its source map. If that file is published too, anyone can read the Target’s original, unminified source code. The scan saw the pointer; it did not request the map.',
    remediation: 'Do not publish source maps for production code, or restrict who can fetch them.',
    examine: ({ sourceMapScripts }) => orNull(sourceMapScripts),
  },
];
