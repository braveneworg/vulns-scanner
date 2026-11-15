# The scanner is a local, single-user tool

The application runs on the user's own machine for that user alone. There are no
accounts, no per-user rate limits, and private or loopback addresses such as
`localhost:3000` are deliberately accepted as Targets so the user can scan sites
under development.

## Consequences

That premise is enforced, not assumed. Next listens on every network interface
by default and lets a Server Action through when it carries no `Origin`, so
without these three measures anyone on the same network, or a web page whose
name was rebound to `127.0.0.1`, could start scans of this machine's loopback
addresses and read the Reports:

- The `dev` and `start` scripts bind to `127.0.0.1`.
- `src/proxy.ts` refuses any request not addressed to `localhost`,
  `127.0.0.1` or `[::1]`.
- It also refuses any request other than `GET` or `HEAD` whose `Origin` is
  missing or is not one of those hosts.

Running Next by hand with another `--hostname` removes the first; the other two
still hold.

Accepting private addresses is safe only because the machine making the requests
belongs to the person asking. Deploying this application where others can reach
it would turn the scan form into a server-side request forgery vector and an
anonymous crawler. Before any deployment: block private, loopback and link-local
addresses (re-checked after every redirect), and add authentication and rate
limiting. Address validation lives in one place so that block can be added
without touching the scan engine.
