# Hosted invoice-service capture v2

This workflow records how the published Ledgerful v0.2.24 Linux executable
behaves on **`invoice-service`**, a small, synthetic, dependency-free TypeScript
project written only for this proof. It is not a real product repository and its
history is generated deterministically inside the run: fixed author, fixed
dates, twelve history commits, a release commit (`invoice-parent`), then one
reviewed commit that adds an invoice discount call and its test. The commit ids
and file digests are pinned in [fixture/pins.json](fixture/pins.json). The run
checks every fixture file hash before building the history and checks the exact
parent and child commit and tree ids after building them.

The job runs only on a first push to the `proof/0664-invoice-capture-v2` branch
of `Ryan-AI-Studios/ledgerful-verification`. It downloads the official release
archive and sidecar, verifies both pinned SHA-256 values, extracts the pinned
`ledgerful` executable, and checks its SHA-256 digest. No Rust toolchain or
Cargo is needed. The fixture's tests run with the runner's Node.js through the
fixture's own npm scripts; nothing is installed for the fixture. All daemon
traffic is loopback-only (`127.0.0.1`) and the capture runs with
`LEDGERFUL_NO_NETWORK=1`.

## What is captured

The run follows the v2 scenario recipe in a fixed `/tmp/invoice-service` work
root so human-readable paths are stable:

- `version.txt`, `doctor.txt`, `doctor-json.json`, `verify-health.json`
- `scan-impact.txt` (`ledgerful scan --impact --base-ref HEAD^`)
- `verify-dry-run.json` and `verify-executed.json` (the auto-policy
  `verify --scope full --capture-change-evidence --json` run and its dry run)
- `baseline-compare.json` and the authenticated `change-evidence-api.json`
- `verify-signatures.txt`, `export-manifest.json`, `ledger.csv`,
  `verify-against-export.txt`
- `search.txt`, plus supporting command outputs such as `init.txt`, the index
  JSON, baseline/prepare JSON and API status/project/compliance responses

Each recorded command has its exact executable/argv, exit code, and stdout file
in the artifact. Stdout files are **verbatim** stdout with ANSI escape
sequences removed only. Stderr is kept private in runner scratch and is
represented in the receipt by size and SHA-256 only. The daemon token is never
written to an artifact.

`receipt.json` (schemaVersion 2) is a projection: it records the release
identity, fixture commit ids, check and assertion outcomes, and structured
fields for the website. Raw stdout files are the source of truth; the receipt
references each raw file by name, size and SHA-256 and does not replace it.
Assertions run after the raw outputs are written and fail the run with a clear
message if the observed outputs do not match the scenario.

## Dashboard screenshots

Chromium opens the original embedded dashboard, signs in with the loopback
token, opens the reviewed commit's Change evidence panel, waits for its
evidence to render, and records the sidebar status text from the DOM before
capturing at 1440x900:

- `dashboard-changes.png` — viewport with the Changes table and the top of the
  Change evidence panel
- `dashboard-dependency.png` — element screenshot of the Dependency changes
  section only, showing the added `src/invoice.ts → src/discount.ts` relationship
- `dashboard-full.png` — full-page Changes capture kept for the record
- `dashboard-hotspots.png` — viewport of the Hotspots page (real 90-day ranking
  for the fixture)
- `dashboard-verify.png` — viewport of the Verify / Verification History page
  (healthy verification card, trend and tracked steps)

The Dashboard home (`/dashboard`) is intentionally not captured: for this
clean, pre-dated fixture the released v0.2.24 `/api/snapshot` returns
`recent_changes: []` (the page feed uses a 7-day window while the fixture
commits are older) and `pending_transactions: 0`, `unaudited_drift: 0`, so the
page always shows its "No data yet" empty state. Plain `ledgerful scan`,
`ledgerful scan --impact` and the existing `scan --impact --base-ref HEAD^`
step leave that snapshot unchanged.

Every captured page records `emptyState` (read from the DOM headings/text and
populated table rows) in the receipt, both per screenshot and in
`dashboard.pages`. An empty state on a page intended for display is recorded
as an `empty_state:<page>` warning, not a hard failure.

The capture does not alter the page DOM, styles or text. Each screenshot is
written to the artifact folder as soon as it is taken, so a later failure keeps
the earlier images. Screenshot-framing checks, a slow background network and
non-CSP console messages are recorded as warnings in `receipt.json`; the browser
flow only fails hard when sign-in does not work, the Changes page or evidence
panel never renders, the sidebar status is `Critical`, a non-loopback request is
attempted, or a page safety check (private text, CSP violation, sign-in form
still visible) fails.

A failed run still uploads whatever outputs and screenshots were produced. The
private-output hygiene scan runs on every path before upload; any file that
contains a private value or runner path is deleted from the artifact folder and
named in the receipt's `hygiene` section.
