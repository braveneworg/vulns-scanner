# Agent & Contributor Guidelines

Last updated: 2026-11-29

<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

Single source of truth for how to work in this repository — for humans and for
every AI coding agent. Tool-specific files (e.g. `CLAUDE.md`) defer to this
document. Directory-specific rules live in nested `AGENTS.md` files — load
them on demand as described below; never preload everything.

## How to work

- Every edit happens in a worktree branched off freshly-fetched `origin/main`
  (`.claude/worktrees/<type>-<name>`, branch renamed to `<type>/<name>`) —
  never in the main checkout.
- TDD is non-negotiable: write the test first, watch it fail, then implement.
  Every feature and bug fix ships with tests.
- Quality over speed. These guidelines are binding — when code can't comply,
  say so rather than silently working around them.
- Reuse before you create — search for an existing component, type, field, or
  util before adding one. Server Components, Server Actions for mutations, and
  named exports are the default posture.
- Gate before committing — all four must pass:
  `pnpm run typecheck && pnpm run test:run && pnpm run lint && pnpm run format`.
- When corrected — or when you catch your own mistake — record the lesson in
  the nearest `AGENTS.md` (the nested one for the directory you were working
  in, otherwise this file) before continuing, so it never happens again. Write
  it as a rule with its reason, next to the rules it belongs with. There is no
  separate lessons directory.

## Hard constraints

1. **Secrets and `.env*`** — never read, print, copy, decrypt, or pipe the
   contents of `.env*`, `.envrc`, `*.pem`, `*.key`, `id_*`, `.aws/credentials`,
   `.npmrc`, `~/.config/gh/hosts.yml`, or any secret-bearing file — with any
   tool, even piped through `head`/`wc` or redirected; running the command
   captures the value regardless. Never quote or log any value from them, even
   partially; never run `git diff`/`show`/`log -p`/`grep` on paths that may
   contain secrets without confirming the path is safe. Treat all `.env*` as
   production secrets (gitignored / "dev only" does not make them safe);
   refuse pasted `.env` content. Redact to `***` any env var matching
   `*_URL`, `*SECRET*`, `*TOKEN*`, `*KEY*`, `*PASSWORD*`, `*PASSWD*`,
   `*CREDENTIAL*`, `*DSN*`, `*CONNECTION*` before it could appear in output.
   If a task "needs" a secret value, ask for a placeholder. If a secret (even
   partial) appears in any output or input: stop, tell the user it must be
   rotated, do not repeat it, and wait.

## Directory guides (load on demand)

Before working under a directory, read its `AGENTS.md`:

| File                                     | Covers                                                                                |
| ---------------------------------------- | ------------------------------------------------------------------------------------- |
| [`src/AGENTS.md`](src/AGENTS.md)         | Architecture, TypeScript rules, data fetching, unit testing, naming                   |
| [`src/app/AGENTS.md`](src/app/AGENTS.md) | Components, forms, styling, accessibility, performance — covers `src/components/` too |
| [`src/lib/AGENTS.md`](src/lib/AGENTS.md) | Server Actions, repositories, services, validation, decorators                        |

## Stack

Versions track `package.json` — update this block when they change.

- TypeScript 7 (strict), Node 24 and pnpm 12 — both pinned in `mise.toml`,
  never global; `mise install` provides them. `pnpm exec` for CLI tools
  (`tsx`, `oxlint`, `vitest`, …). `packageManager` and `engines.node` in
  `package.json` must match `mise.toml`; `scripts/toolchain-pins.spec.ts`
  fails when they drift. There is no `.nvmrc`.
- Next.js 16 (App Router, Turbopack dev, webpack build), React 19.
- shadcn/ui (Radix), Tailwind v4, lucide-react, RHF 7 + Zod 4;
  TanStack Query 5; Vitest 4
- `playwright-core` (Apache-2.0, no npm dependencies) drives the headless
  browser, and only `src/lib/scanner/browser/` may import it: the browser's
  one job is to record an Observation per Scanned Page, so Checks and
  component detection stay plain functions that are tested with hand-written
  Observations. Its Chromium build is not an npm package: run
  `pnpm exec playwright-core install chromium-headless-shell` once per
  machine and again after every `playwright-core` bump.
- `shadcn` itself is **not** a dependency and must not become one. Add
  components with `pnpm dlx shadcn@latest add <component>`; its Tailwind
  stylesheet is vendored at `src/app/shadcn.css`. The package is the CLI, and
  installing it for one CSS file pulled in ~220 packages — the only route to
  7 of the 16 vulnerable packages in the 2026-10 audit, one of them unfixable.
  Never run `shadcn init` here.
- oxlint 1 (`.oxlintrc.json`), not ESLint — typescript-eslint hard-throws on
  TypeScript 7, so the whole ESLint stack is incompatible with this repo's
  compiler. TypeScript 7 is the Go port and no longer ships the JavaScript
  compiler API that typescript-eslint imports; `tsc` itself still runs, so
  the break stays invisible until a tool imports that API. oxlint parses TS
  natively in Rust and has no `typescript` peer. Never silence an unmet
  `typescript` peer warning without loading the package and calling the API
  it uses.
  `eslint-plugin-security`, `eslint-plugin-better-tailwindcss`, and
  `eslint-plugin-simple-import-sort` still run, loaded through oxlint's
  `jsPlugins` bridge. **`jsPlugins` is alpha and not subject to semver** —
  this is an accepted, deliberate risk. If an oxlint bump makes those rule
  sets vanish, that is the cause; pin oxlint rather than deleting the rules.
- Import order is `simple-import-sort` (not `import/order`, which oxlint
  lacks and whose namespace would collide with oxlint's built-in `import`
  plugin). Groups: side-effect → `node:` → react → next → external → `@/` →
  parent → sibling, blank line between each. Always autofixable — run
  `pnpm run lint`, never hand-sort.
- Arrow functions are enforced by core `func-style` + `prefer-arrow-callback`,
  both native to oxlint. App Router special files (`page`, `layout`, `route`,
  …) are exempt in `.oxlintrc.json`, matching the old ESLint setup.
  `eslint-plugin-perfectionist` and `eslint-plugin-prefer-arrow-functions`
  are **not** options here — both depend on `@typescript-eslint/utils` and
  would reintroduce the TS 7 break.
- `PageProps` / `LayoutProps` / `RouteContext` are Next-generated globals, not
  imports. They only exist after `next dev`, `next build`, or `next typegen`,
  which is why `typecheck` runs typegen first — and why lint-staged's staged
  gate calls `pnpm run typecheck` rather than `tsc` directly. A fresh clone
  therefore needs no manual typegen before its first commit.
- lint-staged is configured in `lint-staged.config.mjs`, **not** in
  `package.json` — the TypeScript entry has to be a function
  (`() => 'pnpm run typecheck'`), which JSON cannot express. lint-staged
  appends staged filenames to every string command, and passing input files to
  `tsc` on the CLI makes it ignore `tsconfig.json` and compile with default
  options. The function form is lint-staged's documented escape hatch; keep it.
  `tsc-files` used to fill this role and was removed — under pnpm's isolated
  store it never spawned a compiler and exited 0 on everything. Trust a gate
  only after watching it fail on a known-bad input.
- Vitest transforms with **oxc**, not esbuild — an `esbuild` block in
  `vitest.config.ts` is silently ignored. Use `oxc: { target: … }`.

## Commands

```bash
pnpm run dev                  # Dev server (Turbopack), bound to 127.0.0.1 — see below
pnpm run build                # Production build (webpack)
pnpm run test:run             # All specs once, real-browser ones included (test = watch mode)
pnpm run typegen              # Generate .next/types (PageProps, LayoutProps, …)
pnpm run typecheck            # next typegen && tsc --noEmit
pnpm run lint                 # oxlint check + auto-fix (--max-warnings 0)
pnpm run format               # Prettier write (format:check = no write)
```

`dev` and `start` bind to `127.0.0.1` because the scanner is a local,
single-user tool: it has no accounts and accepts private and loopback
addresses as Targets. Reachable from the network, it would let anyone start
scans of this machine's loopback addresses and read its Reports. Never run it
with another `--hostname`.

## Commits & git hooks

- Conventional Commits, enforced by commitlint: header ≤50 chars INCLUDING the
  `type(scope): ` prefix and gitmoji (counts as 2); body/footer lines ≤72.
  Format `type(scope): <gitmoji> subject` — `feat: ✨`, `fix: 🐛`,
  `refactor: ♻️`, `perf: ⚡`, `docs: 📝`, `test: ✅`, `chore: 🔧`, `style: 🎨`.
  The type drives the automated version bump + `CHANGELOG.md` — pick it
  accurately.
- Never commit or push to `main`; never bypass hooks with `--no-verify`; never
  add AI attribution / `Co-authored-by` lines. Atomic commits when working
  autonomously.
- pre-commit refuses a commit with nothing staged, so `git commit --amend`
  cannot reword a message on its own. For the tip commit, `git reset --soft
HEAD~1` and commit again with the right message, then check the tree is
  unchanged. Count before writing a number into a commit message.
- Verify and commit in separate commands, and read the verification's result
  before committing. `set -e` does not stop every agent shell on a failed
  check: a commit chained after a seeded test run went ahead with three
  failing seeds.
- Husky: **pre-commit** blocks `main`, runs gitleaks, lint-staged, and
  `vitest --changed`; **pre-push** requires up-to-date with `origin/main`,
  rejects WIP/`fixup!` commits, then runs the full gate — `pnpm run typecheck`,
  `lint`, `format:check`, and `test:coverage:check`; **commit-msg** runs
  commitlint; **post-merge** reinstalls deps when the lockfile moved.
- pre-push judges a push by the ref lines git sends it, not by proxies. The
  gate runs for every push that carries commits — there is no "nothing
  relevant changed" shortcut, because no file type is provably inert. `main`
  is protected by the remote ref name as well as by the checked-out branch,
  and a delete-only push is exempt from everything except that protection.
  An earlier hook skipped the gate when no `.ts`/`.tsx` file changed and let
  a dependency-only push with a major `next` bump through unchecked.
- Shared hook machinery lives in `.husky/lib.sh`, sourced by all four hooks.
  Add a gate with `run_gate <label> <remedy> <cmd…>` rather than a fresh
  `if ! …; then echo; exit 1; fi` block, and give any multi-outcome helper
  named tokens instead of exit codes: a number carries no meaning at the call
  site, and two helpers in one hook once gave `1` and `2` opposite meanings.
- The staged gate covers exactly what `lint-staged.config.mjs` globs. New
  directories of code need an entry, or they are committed unlinted while the
  hook still reports success (lint-staged exits 0 when nothing matches).

## Conventions

- Secure defaults always (CORS, cookie flags, rate limits); least privilege;
  validate and sanitize all external input. Config and secrets in env vars —
  never hardcoded. Auth cookies are `httpOnly`/`secure`/`sameSite`; web
  storage only for non-sensitive client state.
- Dependencies: reuse an existing one before adding (check `package.json`);
  weigh bundle size, maintenance, security, and whether its licence can be
  combined with the MPL-2.0 this project is under.
- The project is under the MPL-2.0, which covers a file once its notice is
  attached. Every source file written here (`.ts`, `.tsx`, `.js`, `.mjs`,
  `.css`, shell and git hooks) begins with a `Copyright (c) <year> <holder>`
  line and then the three-line notice, after a `#!` line where there is one;
  copy both from any file. The licence names no copyright holder, so that
  line is where a file says whose it is. Third-party files
  (`src/components/ui/`, `src/app/shadcn.css`, `data/`) keep their own
  licence and get neither. `scripts/licence-notice.spec.ts` fails on any of
  these mistakes.
- When editing a line, confirm nearby comments are still accurate.
- Refactor with confidence — tests, types, and review catch mistakes. Update
  or remove tests to match the new structure; no orphaned tests or code.
