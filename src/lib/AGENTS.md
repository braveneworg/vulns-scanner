# src/lib/ — Server layer

Read with [`src/AGENTS.md`](../AGENTS.md).

> None of the subdirectories below ship with the template — `src/lib/` starts
> with just `utils.ts`. Create each one when you first need it; the layout here
> is the convention to follow, not a map of what is already present.

- `actions/` — Server Actions, `'use server'` at top. Every action validates
  its args with Zod, wraps work in `try`/`catch`, and revalidates as needed.
- `services/` — business logic; components stay presentation-focused.
  The NVD lookup (`NvdService`) keeps the NVD's pace for the whole process,
  never rejects, and stops when its caller's signal is aborted. Call it from
  anywhere, at any time: never put a pause, a queue or a "one at a time" rule
  around it, and never catch for it. Callers once did all three, and the pace
  still leaked between a scan and the re-check after it.
  A scan (`runScan`) is handed a way to open a browser, never an open one. It
  decides what the browser looks for, from the Advisory data and the Checks,
  and closes it when the scan ends or is cancelled. Never open, configure or
  close a browser around it: what the browser was asked for and what the scan
  then matches must be decided in one place, or a mismatch finds nothing and
  fails nowhere.
  A Report is written only through `ReportService`, which is handed a result
  and renders the document itself, so the two saved files cannot disagree.
  Never call `ReportRepository`'s `save` or `replace` from anywhere else.
  Reading and listing Reports goes to the repository directly.
- `validation/` — Zod schemas for all external input.
- `repositories/` — everything that reads or writes stored data (here: files
  under `reports/` and `data/advisories/`). Nothing else touches the file
  system.
- `scanner/` — the scanner's domain logic, as plain functions over
  Observations: `checks/`, `components/`, `crawl/`, `report/`, its `types/`,
  and `browser/`, the only place that may import `playwright-core`
  — the browser only records Observations, so everything else here is tested
  with hand-written ones. Services orchestrate it; it calls no service.
  Fixtures for its specs live in `scanner/test-utils/`, never beside
  production modules.
  Detecting and matching components goes through `detected-components.ts`:
  `detectComponents` (Observations in, no network) and `matchComponents`
  (asks the NVD, builds the Findings). Specify what is behind them through
  those two, in `detected-components.spec.ts`; the tables of NVD names are
  data and are checked there as data. A Finding records how its component was
  identified (`identifiedFrom`); never work that out from Confidence. Only
  the reading of results saved before that was recorded still does.
- Mark server-only modules with `'server-only'` (specs mock it:
  `vi.mock('server-only', () => ({}))`).
