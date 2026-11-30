# Site Vulnerability Scanner

Examines a public website from the outside and reports the security weaknesses that can be observed without attacking
it. You type a web address, the scanner loads the site in a headless browser the way a visitor would, and you get a
self-contained HTML Report of what it found.

It runs on your own computer, for you alone. There is no account, no database and nothing to deploy.

## Use it for good

> **Important: read this before you scan anything.**
>
> If you use any code in this repository for bad or to do evil, you alone are responsible for the consequences,
> criminal, civil or otherwise. Scan only a Target you own or have permission to examine.
>
> That being said: go have fun, and find out whether your deployed site has vulnerabilities!

The software comes with no warranty of any kind, and its contributors are not liable for what you do with it. See
sections 6 and 7 of the [`LICENSE`](LICENSE).

## What a scan does

A scan is a **Passive Scan**. It requests only what an ordinary visitor's browser would request and draws its
conclusions from the responses.

- It starts at the address you entered and follows links within the same origin, up to 25 pages, pausing one second
  between requests.
- It stays out of pages the Target's `robots.txt` asks crawlers to avoid.
- It reads the code the Target serves to every visitor. It never sends injection payloads, fuzzes parameters or guesses
  paths.
- It presents itself as Google Chrome in its request headers. If the Target challenges, refuses or rate-limits it, the
  scan stops and says so. It does not retry or work around the block.

What it looks for:

| Area       | Checks                                                                                                                                                                                                                                                                                                           |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Transport  | Invalid or expired certificate, no HTTPS, HTTP not redirected to HTTPS, missing HSTS, HTTPS page loading scripts over HTTP                                                                                                                                                                                       |
| Headers    | Missing or permissive Content-Security-Policy, no clickjacking protection, missing `X-Content-Type-Options`, missing `Referrer-Policy`, server or framework version disclosed                                                                                                                                    |
| Cookies    | Cookie without `Secure`, session cookie without `HttpOnly`, cookie without `SameSite`                                                                                                                                                                                                                            |
| Content    | Secrets in served code, scripts from a compromised source, code that may allow DOM-based cross-site scripting, forms or password fields over HTTP, password forms using GET, error details or stack traces shown, third-party scripts without an integrity hash, credentials in web storage, exposed source maps |
| Components | Front-end libraries and announced server software with a known version, matched against published Advisories from [Retire.js](https://github.com/RetireJS/retire.js) and the [NVD](https://nvd.nist.gov)                                                                                                         |

Every Finding has a Severity (Critical, High, Medium, Low or Informational) and a Confidence. _Confirmed_ means the scan
observed the thing itself. _Unconfirmed_ means it rests on something less direct, such as a version the Target reported
about itself.

A Passive Scan cannot see software the Target runs but never reveals, anything behind a login, or weaknesses that only
show when a Target is attacked. **A Report with no Findings does not mean the Target is safe.** Each Report ends with a
Coverage Statement saying what the scan did and did not examine.

[`CONTEXT.md`](CONTEXT.md) defines every capitalised term used here and in the Reports.

## Requirements

| Requirement  | Version   | Notes                                                                                                          |
| ------------ | --------- | -------------------------------------------------------------------------------------------------------------- |
| **mise**     | any       | Installs the two below. See [mise.jdx.dev](https://mise.jdx.dev/getting-started.html).                         |
| **Node.js**  | `24.21.0` | Pinned in `mise.toml`.                                                                                         |
| **pnpm**     | `12.10.1` | Pinned in `mise.toml`, and in `packageManager` for corepack.                                                   |
| **Chromium** | n/a       | The headless browser build that scans run in. Installed by a command below, not by `pnpm install`.             |
| **gitleaks** | any       | _Optional, for contributors._ The pre-commit hook scans staged changes for secrets and warns if it is missing. |

## Getting started

```bash
# 1. Get the code
git clone https://github.com/braveneworg/vulns-scanner.git
cd vulns-scanner

# 2. Install the pinned Node and pnpm (both come from mise.toml)
mise install

# 3. Install dependencies. This also installs the git hooks.
pnpm install

# 4. Install the headless browser that scans run in. Once per machine,
#    and again whenever playwright-core is upgraded.
pnpm exec playwright-core install chromium-headless-shell

# 5. Start the app
pnpm run dev
```

Open [http://127.0.0.1:3000](http://127.0.0.1:3000).

Not using mise? Install the Node version from `mise.toml` yourself and run `corepack enable`, which reads the pnpm
version from `packageManager`.

### Optional: an NVD API key

Scans work without one. A key raises the NVD's rate limit from 5 to 50 requests per 30 seconds.
[Request a key](https://nvd.nist.gov/developers/request-an-api-key), then:

```bash
cp .env.example .env.local
```

and set `NVD_API_KEY` in `.env.local`. That file is git-ignored. Never put a real value in `.env.example`.

## Using it

1. Type a web address, for example `example.com`, and press **Scan**. There is no need to type `https://`: it is tried
   first, then `http://`.
2. Watch the page count while the scan runs. **Cancel** stops it. One scan runs at a time.
3. The Report opens when the scan finishes. It is also listed under **Past Reports** on the home page.
4. **Re-check** matches a saved Report's Detected Components against Advisories as they are now, without visiting the
   Target again. Use it to find Advisories published since the scan. The NVD is asked about each component in turn, so
   it takes a few seconds apiece.

Reports are saved in `reports/` as one `.html` file and one `.json` file each. The HTML file stands alone, so you can
open it or send it without the scanner. The folder is git-ignored.

### What leaves your computer

- Requests to the Target, as a visitor's browser would make them.
- Lookups to the NVD, carrying only the product name and version of each Detected Component. The Target's address is
  never sent.

NVD answers are kept in `data/advisories/nvd-cache/` for seven days so a repeated lookup does not ask again.

### Keep it local

The app accepts loopback and private addresses as Targets, which is safe only while the person asking is the person at
the computer. So `dev` and `start` bind to `127.0.0.1`, and the app refuses any request that is not addressed to
`localhost`, `127.0.0.1` or `[::1]`. Do not put it behind a public address or a reverse proxy.

## Scripts

Run any of these with `pnpm run <script>`.

### Running the app

| Script             | What it does                                                                       |
| ------------------ | ---------------------------------------------------------------------------------- |
| `pnpm run dev`     | Starts the dev server with Turbopack on `127.0.0.1:3000`. This is the one you want |
| `pnpm run build`   | Makes a production build with webpack                                              |
| `pnpm run start`   | Serves the production build on `127.0.0.1:3000`. Run `build` first                 |
| `pnpm run typegen` | Generates Next's route types into `.next/types` without starting a server or build |

Pass a different port after the script name: `pnpm run dev --port 4000`.

### Quality gates

The first four must pass before a commit:

| Script                  | What it does                                                           |
| ----------------------- | ---------------------------------------------------------------------- |
| `pnpm run typecheck`    | Runs `next typegen`, then `tsc --noEmit`                               |
| `pnpm run test:run`     | Runs the whole test suite once                                         |
| `pnpm run lint`         | Runs oxlint and fixes what it can. Any warning fails it                |
| `pnpm run format`       | Rewrites files with Prettier                                           |
| `pnpm run format:check` | Reports files Prettier would change, without writing. Used by pre-push |

```bash
pnpm run typecheck && pnpm run test:run && pnpm run lint && pnpm run format
```

`lint` and `format` change files. Look at the diff afterwards.

### Testing

| Script                         | What it does                                                                                      |
| ------------------------------ | ------------------------------------------------------------------------------------------------- |
| `pnpm run test`                | Watch mode with a quiet dot reporter                                                              |
| `pnpm run test:run`            | Single run                                                                                        |
| `pnpm run test:watch`          | Watch mode with full reporter output                                                              |
| `pnpm run test:ui`             | Opens the Vitest UI in a browser                                                                  |
| `pnpm run test:coverage`       | Single run that also writes a coverage report to `coverage/`                                      |
| `pnpm run test:coverage:check` | Coverage run, then a comparison with the baseline in [`COVERAGE_METRICS.md`](COVERAGE_METRICS.md) |

The suite has three parts: `node` (`*.spec.ts`), `happy-dom` (`*.spec.tsx`) and `browser` (`*.browser.spec.ts`). The
`browser` specs drive the real headless browser against a fixture site on `127.0.0.1`, never a public host. Without the
Chromium build from step 4 they fail and print the install command.

Coverage must stay at or above 95% on every metric and within 2% of the baseline. When coverage improves,
`test:coverage:check` writes the new baseline into `COVERAGE_METRICS.md`.

### Housekeeping

| Script                   | What it does                                                                                                                                                                         |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `pnpm run prepare`       | Installs the Husky git hooks. pnpm runs it for you after `pnpm install`                                                                                                              |
| `pnpm run init-template` | **Do not run it.** It is left over from the starter template this project was generated from. It rewrites `package.json`, this README and `COVERAGE_METRICS.md`, then deletes itself |

## Project structure

```
src/
├── app/                    # The one page, plus the API routes
│   └── api/
│       ├── reports/[id]/   # Serves a saved Report
│       └── scans/current/  # Scan progress (GET) and cancel (DELETE)
├── components/             # Scan form, Report list, Re-check button
│   └── ui/                 # shadcn/ui primitives
├── hooks/queries/          # TanStack Query hooks
└── lib/
    ├── actions/            # Server Actions: start a scan, re-check a Report
    ├── services/           # Scan, Report, NVD lookup, the one active scan
    ├── repositories/       # The only code that touches the file system
    ├── validation/         # Zod schemas for everything that arrives from outside
    └── scanner/
        ├── browser/        # Drives the headless browser. The only importer of playwright-core
        ├── crawl/          # Links to follow and robots.txt rules
        ├── checks/         # The fixed catalogue of Checks
        ├── components/     # Detecting components and matching them against Advisories
        └── report/         # Renders the HTML Report
data/advisories/            # The Retire.js data that components are matched against
reports/                    # Saved Reports (git-ignored, made by the first scan)
scripts/                    # Repo tooling: the coverage gate, and specs for the git hooks
```

## Advisory data

`data/advisories/retire-js-repository.json` is an unmodified copy of the Retire.js repository. Every Report states the
date of the copy it used. [`data/advisories/README.md`](data/advisories/README.md) says how to refresh it.

## Contributing

- Work on a branch, never on `main`. The pre-commit hook refuses commits there.
- Write the test first. Every feature and bug fix ships with tests.
- Start every new source file with a copyright line and the MPL notice. Copy both from any existing file.
  `scripts/licence-notice.spec.ts` fails until they are there.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org) with a gitmoji:
  `type(scope): <gitmoji> subject`, header at most 50 characters. commitlint enforces this.
- The git hooks run the gates for you: `pre-commit` scans for secrets, lints staged files and runs the tests for what
  changed; `pre-push` requires the branch to be current with `origin/main` and runs the full gate with the coverage
  check.

The full guidelines are in [`AGENTS.md`](AGENTS.md), with per-directory guides in [`src/AGENTS.md`](src/AGENTS.md),
[`src/app/AGENTS.md`](src/app/AGENTS.md) and [`src/lib/AGENTS.md`](src/lib/AGENTS.md).

## License

MPL-2.0 © Michaux Kelley

This project is under the [Mozilla Public License 2.0](LICENSE). Its own source files carry a copyright line and the
notice the licence asks for; a file changed or added under it stays under it.

Third-party material in this repository keeps its own licence:

- `src/components/ui/` and `src/app/shadcn.css` come from [shadcn/ui](https://ui.shadcn.com) (MIT).
- The Advisory data under `data/advisories/` comes from Retire.js (Apache-2.0, see
  [`data/advisories/RETIRE-JS-LICENSE.txt`](data/advisories/RETIRE-JS-LICENSE.txt)).
