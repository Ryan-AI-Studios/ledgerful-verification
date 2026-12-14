# Engine dead-code fixture isolation proof

Source-only preparation for the two slow dead-code fixtures that initialized their repositories through the parent test process. The pinned patch changes initialization to the existing child CLI path. It preserves the fixture data, exact test names and assertions.

| Input | Identity |
| --- | --- |
| Protected Engine snapshot | `260efabbf54a02d81fd797e8c208b13de004efc4` |
| Base tree | `4dca0ed8d31db519e31597c9bc7e77320bad8988` |
| Base test blob | `5a3ba24cb6d3fd0d8763d7b878d686b2adbed43b` |
| Reviewed patch SHA-256 | `ec81a77ec6bbd84910d2074ad494613a731674aef3b71374825f1c02d00df5f8` |
| Amended tree | `92a7e81f5b93303dce25618d3a1a830f0a259ebe` |
| Amended test blob | `b5361370f953a3a5904b441cc1513cbb83c94018` |

The exact base was observed on Engine main and passed its [protected push CI](https://github.com/Ryan-AI-Studios/Ledgerful/actions/runs/49274680842). The proof fetches that public commit directly. It verifies the original tree and file, applies the checked patch in ephemeral runner scratch, and checks the amended index tree, working file and sole staged change. The proof repeats those checks after testing, along with the patch's Git blob and SHA-256. The patch retains its original LF bytes and unified-diff context markers. The Engine candidate is separately checked for whitespace errors. This proof needs no Engine topic branch or product merge slot.

The one-shot verification branch is `proof/engine-dead-code-same-process-260efab`. The workflow admits its original push only in the public verification repository, validates the parentless commit and exact workflow context, and records the runner image and version. Pinned Rust 1.98.1 runs three repetitions each on Windows 2025 and Ubuntu 24.04 with two libtest threads. Every repetition must emit one `running 2 tests` banner, one successful row for each of the following names, and one passing footer with two passed and zero failed, ignored or measured.

- `cli_dead_code::dead_code_trait_impl_analyze_not_unreachable_unused_stays__slow`
- `cli_dead_code::dead_code_explain_indexed_empty_findings_copy__slow`

Each platform uploads one bounded `receipt.json`. Source checkouts, Cargo build outputs and raw streams stay on the runner. A passing result establishes same-process execution, with no claim about temporal overlap. Before the one-shot launch, independently review the exact staged tree and intended public branch, including disclosure and receipt bounds. After launch verify both original provider jobs, attempts and ZIP digests, exact receipt members and source bindings. Standard Engine PR CI, Security and review still govern any later product merge.
