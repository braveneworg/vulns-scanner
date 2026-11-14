# The scanner is a local, single-user tool

The application runs on the user's own machine for that user alone. There are no
accounts, no per-user rate limits, and private or loopback addresses such as
`localhost:3000` are deliberately accepted as Targets so the user can scan sites
under development.

## Consequences

Accepting private addresses is safe only because the machine making the requests
belongs to the person asking. Deploying this application where others can reach
it would turn the scan form into a server-side request forgery vector and an
anonymous crawler. Before any deployment: block private, loopback and link-local
addresses (re-checked after every redirect), and add authentication and rate
limiting. Address validation lives in one place so that block can be added
without touching the scan engine.
