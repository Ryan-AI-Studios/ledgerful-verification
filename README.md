# Ledgerful verification

This repository runs a focused hosted proof for Ledgerful Engine PR #814 on Windows and Linux. The workflow runs three exact Rust integration cases with an authored session ID and non-interactive flag in the test harness environment. The cases remove both variables before launching the child CLI. The receipt records the harness inputs and the selected cases' outcomes. It cannot demonstrate that the test bodies overlapped or independently reconstruct the discarded command streams.

## Run the proof

Push the reviewed initial commit to the standalone repository's default branch, `main`. The push has no workflow trigger. Once the repository is public, an authorized operator can manually dispatch **Engine 814 public session-gap libtest proof** on `main` and enter the reviewed verification commit's full SHA. The jobs require that SHA, a public repository owned by Ryan AI Studios, and the first attempt of a manual run. Rerun attempts skip the jobs. A new manual dispatch can run a separate proof, so the operator should dispatch only once for the approval and record the run ID.

The workflow checks the public PR's identity and fetches the public branch anonymously. It verifies the pinned commit, parent, tree and changed-file blob before testing. A detached checkout and clean-worktree checks bind the command to that source. The pinned Engine head is `7d1336cb66364d0d6bfd81a43b9dde0c9b2f7fc3`. The workflow stops if the reviewed PR coordinates change. [Engine PR #814](https://github.com/Ryan-AI-Studios/Ledgerful/pull/814)

## Read the proof

Each admitted platform job can upload one bounded `receipt.json`. For a pass, check the receipt's verification commit, platform, run ID, Engine commit, three named passing rows and zero failures against the GitHub run and job. For a stop, use the fixed stage recorded in the receipt. Check both platform jobs and record their artifact IDs and archive and receipt SHA-256 digests. Verify the workflow file digest at the verification commit against the reviewed digest. Admission, cancellation or upload failures can leave a run without a receipt. The wrapper captures Cargo output in runner scratch and deletes it after deriving the receipt.

## License

Ledgerful verification is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE), with the [Ledgerful Commercial Exception](COMMERCIAL-EXCEPTION.md). The repository mirrors both documents verbatim from the pinned Ledgerful Engine source. Engine code fetched by the workflow remains subject to its upstream terms.


## Provenance and scope

The workflow derives from the independently reviewed Engine #814 public proof draft with SHA-256 `62226d1595e8cb2509ca7f536b7f556273ffbb00a8682d98d1fdf02dd7837cb6`. This repository contains the proof wrapper and documentation. The wrapper fetches Engine source from its public upstream at run time, where the upstream license applies. [Ledgerful Engine license at the pinned commit](https://github.com/Ryan-AI-Studios/Ledgerful/blob/7d1336cb66364d0d6bfd81a43b9dde0c9b2f7fc3/LICENSE)

A generated-only Phase B workflow is outside the initial release scope. Real-cohort execution requires separate approval and its own custody and verification gates.
