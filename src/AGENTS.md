# src/ — Architecture & TypeScript

Deeper rules: [`src/app/AGENTS.md`](app/AGENTS.md) (UI, forms, styling),
[`src/lib/AGENTS.md`](lib/AGENTS.md) (server layer). Lessons: load
`docs/lessons/react-nextjs/` before UI/bundling work.

## Architecture

> The server-layer paths named below — `src/lib/actions/`,
> `src/lib/validation/`, `src/app/api/`, `src/lib/query-keys.ts`,
> `@/hooks/query-options` — do **not** ship with the template. They are where
> this project expects that code to live; create each on first use. Everything
> else in this section describes code that is already here.

- Server Components by default; `'use client'` only for interactive
  components. Client Components never call services, instead API routes.
  Server Actions for mutations, API routes for queries. Mark server-only
  modules with `'server-only'`.
- Mutations → Server Actions (`src/lib/actions/`). Queries → API routes
  (`src/app/api/`), REST conventions: plural nouns (`/api/users`), correct
  verbs (GET read, POST create, PUT/PATCH update, DELETE remove).
  - One exception: a mutation that must take effect _while another Server
    Action from the same client is still running_ goes through an API route.
    Server Actions from one client run one after another, so such an action
    would wait behind the very one it is meant to act on. Cancelling a scan
    (`DELETE /api/scans/current`) is the only case today. Say why in the
    route's doc comment, and wrap the call in a mutation hook as for a query.
- Validate all external input (user input, API responses, Server Action args)
  with Zod (`src/lib/validation/`) before use.
- Every API route and Server Action handles errors with `try`/`catch` and
  returns appropriate HTTP status codes.

## Client data fetching

- TanStack Query with `fetch` to API routes, forwarding the `AbortSignal` for
  automatic cancellation. Stable keys from `src/lib/query-keys.ts`. Never call
  API routes directly from components — wrap each in a custom hook (e.g.
  `useUsersQuery`) that forwards the signal and abstracts the query, with
  jsdocs explaining behavior and return value.
- `{ cache: 'no-store' }` only for never-cacheable requests (e.g. auth
  status); otherwise rely on TanStack Query caching/invalidation.
- Each `useEntityQuery` hook takes a trailing, spread-last options override so
  call sites can tune `enabled`/`staleTime`/etc. while `queryKey`/`queryFn`
  (and infinite paging) stay locked. Define the override types once — as
  `QueryOptionsOverride` / `InfiniteQueryOptionsOverride` in
  `@/hooks/query-options` — and reuse them across every query hook.

## TypeScript

- No `any`, no non-null assertion (`!`) — define a narrower type or handle the
  null. Prefer specific types over `unknown` / `Record<string, unknown>`.
- Explicit types on function params and return values (always on exported
  components and hooks). `interface` for object shapes; discriminated unions
  for variants; `as const` over enums. Reuse existing types before adding new
  ones.
- Arrow functions over `function` (enforced by `func-style` +
  `prefer-arrow-callback`; App Router special files are exempted in config).
  Code needing `this` / `arguments` / `new` → use a `class` or restructure;
  never suppress.
- Named exports only — except App Router files that require a default export
  (`page`, `layout`, `loading`, `error`, `not-found`, `template`, `default`,
  `route`, `middleware`).
- Never suppress lint/type errors — no `oxlint-disable`, no `@ts-ignore` /
  `@ts-expect-error` / `@ts-nocheck`. Fix the code, or — only when a rule is
  genuinely inapplicable — scope it in `.oxlintrc.json`.
- Prefer destructuring everywhere, including function parameters. Implicit
  return for single-expression bodies; no parens around single params.
- Imports use path aliases — never `../../` traversal except adjacent files:
  `@/*`→`src/*`, `@/components/*`→`src/components/*`,
  `@/ui/*`→`src/components/ui/*`, `@/hooks/*`→`src/hooks/*`,
  `@/lib/*`→`src/lib/*`, `@/utils/*`→`src/lib/utils/*`.

## Unit testing (Vitest)

- Spec files `.spec.ts(x)` adjacent to source. `describe`/`it`/`expect`/`vi`
  are globals — never import them from `vitest`. In server-only specs,
  `vi.mock('server-only', () => ({}))`.
- Mock external deps at the service-layer boundary. Test
  behavior and output, never implementation details. One condition per test —
  never `expect` inside a conditional.
- Deterministic and independent of network, time, and ordering. Remove
  orphaned tests when code is deleted, and orphaned code when tests are
  removed.
- Target 90–95% coverage (exclude config, types, interfaces, generated code);
  don't regress the `COVERAGE_METRICS.md` baseline.
- Specs that drive the real headless browser are named `*.browser.spec.ts`.
  They run in the `browser` Vitest project, as part of `test:run` and of
  coverage, against a fixture Target on 127.0.0.1
  (`scanner/test-utils/fixture-target.ts`) — never a public host. Open the
  browser with `openInstalledBrowser`, which fails with the install command
  when the Chromium build is missing; a spec that skips there reads as a pass.
  Mock `playwright-core` only for what a fixture Target cannot stage: a fault
  (a timeout, a navigation with no response, a body that cannot be read), the
  plain-HTTP question, which is always asked on port 80, or something the
  module's interface never shows, such as whether a tab was closed.
- In a browser spec, open the browser before anything else and return the
  clean-up from `beforeAll`: where the browser is missing, the only failure
  shown is then the one with the install command. For a Target that does not
  answer, serve `HANG_UP`; a closed Target's port can be handed to another
  spec's Target.
- Every spec in a file shares its fixture Targets, and tests run in shuffled
  order, so a Target's request log and the browser's cookies carry over from
  one spec to the next. Assert on the latest request, or on a path only that
  spec asks for, and scope each cookie to the path of the page that sets it.
  The default shuffle seed is fixed: run a new browser spec under several
  `VITEST_SEED` values, because twenty green runs with one seed say nothing
  about order. (Two certificate specs passed 40 runs and failed on the first
  other seed.) The fixture Target closes the connection after every answer
  for the same reason: a browser re-sends a request once when a connection
  it was reusing dies, which made a request count depend on the spec before.
- A function handed to the page (`page.evaluate`, `evaluateAll`) runs in
  Chromium, where coverage cannot see it and Node's rules do not apply. One
  that decides anything (a branch, a pattern, a limit) lives in a file of its
  own, standing alone (no imports, no outer variables), with two kinds of
  spec: one that calls it as the plain function it is and rebuilds it from
  its own text, as `script-inspection.spec.ts` does, and browser specs for
  what only Chromium can show. A pattern the browser
  compiles is held to its samples in both engines
  (`shipped-patterns.browser.spec.ts`): add the sample to
  `scanner/test-utils/`, not to one spec.

## Naming

| Artifact         | Convention                        | Example                                   |
| ---------------- | --------------------------------- | ----------------------------------------- |
| Component file   | kebab-case                        | `user-profile.tsx`                        |
| Component export | PascalCase                        | `export function UserProfile`             |
| Page / API route | folder name                       | `/profile/page.tsx`, `/api/auth/route.ts` |
| Type / Interface | PascalCase, filename matches      | `User.ts`, `UserProfile.ts`               |
| Enum             | PascalCase, filename matches      | `UserRole.ts`                             |
| Hook / Context   | `use` prefix, filename matches    | `useAuth.ts`                              |
| Service          | PascalCase + `Service`            | `UserService.ts`                          |
| Util             | camelCase export, kebab-case file | `format-date.ts`                          |
