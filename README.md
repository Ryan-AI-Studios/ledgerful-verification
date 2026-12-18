# Ledgerful verification

This repository hosts two checks using public Engine source or fixed generated data. Report verification issues through the [Ledgerful issue tracker](https://github.com/Ryan-AI-Studios/Ledgerful/issues). Report suspected credential or data exposure privately to `security@ledgerful.dev`.

## Engine session-notice tests

The Windows and Linux jobs ran three exact Rust integration tests while supplying an explicit session ID and noninteractive flag to the test harness. The tests removed both variables before launching the child CLI. The two retained receipts show the named outcomes and the supplied parent values. They establish the results of a single test process per platform. Concurrent execution of individual test bodies was outside the evidence.

The workflow checked the public [Engine PR #814](https://github.com/Ryan-AI-Studios/Ledgerful/pull/814), commit `7d1336cb66364d0d6bfd81a43b9dde0c9b2f7fc3`, and verified the matching parent, tree and changed blob. The exact proof ran on `07125857b2ecfd70222cf000dbcd937080903607`. It requires the pinned PR to be open and in draft. The original [hosted run](https://github.com/Ryan-AI-Studios/ledgerful-verification/actions/runs/48984319976) is the evidence now that the PR has merged. Before using this workflow for a new change, review and pin the new source and proof commit.

## Generated artifact visibility

The producer uploads a fixed 82-byte receipt and holds its job open for six minutes. A separate observer checks the exact run and attempt, verifies the original ZIP while the job is active, and compares the artifact digest and ID with the completed producer's upload marker. The observer requests only repository-scoped Actions read access. It reads GitHub's public storage domain inventory and downloads the archive without credentials from an exact listed storage host. [GitHub storage inventory announcement](https://blog.github.com/changelog/2026-10-22-meta-api-endpoints-updated-for-actions-blob-storage/)

An authorized operator dispatches **Generated artifact visibility** on `main` with the approved full `workflow_sha`. As soon as GitHub returns the run ID, dispatch **Observe generated artifact visibility** on `main` with the same full `workflow_sha` and the returned `producer_run_id`. Give each workflow one first attempt. If the observation window is missed, preserve the original result and review the cause. A fresh pair requires its own approval.

Use the observer's JSON result. `VISIBLE_DURING_JOB` requires an exact provider match and a verified archive within the open job window. `VISIBILITY_INCOMPLETE` gives the stage that stopped qualification. Both outcomes have `publisher_attribution_proven: false` and `released: false`. The check uses generated data. Running the actual comparison cohort requires its own packet, review and approval.

The December 12, 2026 observer returned `VISIBLE_DURING_JOB` for artifact `16625595058`. It verified the original 211-byte archive during the producer's six-minute hold and matched the upload marker after the producer completed. [Producer run](https://github.com/Ryan-AI-Studios/ledgerful-verification/actions/runs/48994099784) · [Observer run](https://github.com/Ryan-AI-Studios/ledgerful-verification/actions/runs/48994118310)

## License

Ledgerful verification is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE), with the [Ledgerful Commercial Exception](COMMERCIAL-EXCEPTION.md). Engine source fetched by the workflow remains subject to its upstream terms.
