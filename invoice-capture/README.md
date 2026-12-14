# Generated invoice capture

This proof uses the published Ledgerful v0.2.24 Linux executable and a small,
dependency-free invoice fixture written for this capture. Both revisions run
the same integration test through checkout. The parent truncates a half-cent
at the tax calculation and fails the 1,106-cent assertion with a 1,105-cent
result. The child rounds half up. Only the invoice implementation changes.
The historical public evidence bundle has its own source and chronology.

The file hashes and exact parent and child Git identities are in
[fixture/pins.json](fixture/pins.json). The capture recreates both revisions in
a standalone hosted Linux checkout, checks the hashes and tree identities,
and attests the parent before preparing the child. It requires the published
archive, its official sidecar, and the extracted binary to match the exact
0663 release witness pins.

After approval, the first creation of branch `proof/0664-invoice-capture`
in the canonical public proof repository runs the workflow. The released
CLI captures the version, doctor, verification health, index, and exact
revision-bound plan and execution. The released CLI classifies the manually
supplied shell command as unknown. Its recorded exit is command-level
evidence. Separate offline Cargo runs exercise the same named test on each
revision with the pinned toolchain and frozen lockfile. The authenticated graph API independently identifies the exact
checkout-to-invoice call. The baseline comparison counts unchanged relationships
and the released UI shows the observed count. Chromium opens the original
embedded Changes page and captures that observed result.

The run writes a typed receipt with the proof revision, timestamp, release and
fixture identities, arguments, exits, raw stream hashes, attempt identifiers,
and status for each gate. The public artifact includes the bounded receipt and
the browser PNG on success. Only the receipt is emitted on a failed capture.
Unfiltered CLI streams and API bodies stay in private runner scratch until
cleanup. Their byte counts and digests identify the original observations
without including their contents in the artifact. The daemon token stays in
its private file and process memory.

The browser Changes filter can look back at most 365 days. A capture scheduled
after that bound needs a separately reviewed fixture identity. Relationships
and command exits are observations of this fixture and run.
