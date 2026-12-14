# Public protected generated index assay

This diagnostic is for public repository
`Ryan-AI-Studios/ledgerful-verification` (numeric ID `1493979590`).
Its proposed original branch-creation push is
`proof/generated-index-v020-manager-custody`, attempt 1, on GitHub-hosted
Ubuntu 24.04 x64. The fixed workflow path is
`.github/workflows/generated-index-v020-protected.yml`.

The first protected index run authenticated its release inputs and refused
before providing a result. This follow-up logs fixed stage names to stderr
as each boundary passes. The launcher keeps the same refusal behavior and
summary output checks. [First run](https://github.com/Ryan-AI-Studios/ledgerful-verification/actions/runs/49278550918)

The assay is intended to observe one protected invocation of the public
Ledgerful v0.2.20 Linux x86-64 executable against the separately created,
dependency-free public Rust fixture. The fixture bytes under
`assay/fixture` reproduce Git root commit `ad3d1c7c0a0c1ce692cbc6abde7e05892ff044c7`
and tree `a09e2f52e50dfe8ae57edd685fcd3993d0ed478d`. The public scope does
not include the expression oracle, inventory, replay, private fixture, or
any Phase B admission. The earlier c4712e9 generated checkout workflow
establishes a service-lifecycle reference and supplies no identity for this
new job.

The first stage diagnostic reached the launcher grant and refused before retirement.
This diagnostic also distinguishes receipt and mount verification in the original
service and the launcher retirement acknowledgement. Only fixed messages from
the bound service journal can appear in the job log. [Stage diagnostic run](https://github.com/Ryan-AI-Studios/ledgerful-verification/actions/runs/49280379954)

The handoff diagnostic observed the original service acknowledgement before
terminal refusal. This follow-up reports whether the original process exits
and which existing manager requirements fail. It only prints fixed property
names and categories. [Handoff run](https://github.com/Ryan-AI-Studios/ledgerful-verification/actions/runs/49281952239)

The terminal diagnostic observed the original process exit and a cleared
manager execution record. The launcher now holds a systemd RefUnit reference
through the exact terminal and journal readbacks. The reference does not
change any acceptance checks. [Terminal run](https://github.com/Ryan-AI-Studios/ledgerful-verification/actions/runs/49282735770)

## Input and issuer boundary

`assay/provider-inputs.sh` verifies the public branch-creation event and
parentless checkout, queries GitHub for the current run, workflow, and
job IDs, and stages verified-input evidence under a runner-private temporary
directory. It fetches and verifies the pinned public release asset with the
retained attestation, separately checking the attested build on attempt 1
and final publication on attempt 2. The step uses only read permissions.
The raw provider and provenance responses remain local to the job. The
normalized provider fields do not carry a manager boot ID, invocation ID, or
main PID. An approved issuer must observe those independently and combine
them with freshly authenticated provider facts.

The launcher verifies the parked systemd invocation and keeps its PID and
mount namespace descriptors. A bounded helper enters that mount namespace
and provisions the reviewed release on a dedicated tmpfs at
`/run/ledgerful-0550-release`. The helper seals the original mount
read-only and executable before returning its descriptor. The launcher
hands that descriptor and the protected launch receipt to the service
through one root-only Unix socket. The fixed executable path is
`/run/ledgerful-0550-release/v0.2.20/linux-x86_64/ledgerful`.

The service uses its own mount namespace. The launcher creates the
underlying mountpoint before starting the service, then checks that name
against its original device and inode inside the service namespace.
The helper checks propagation before mounting. The launcher and service
hold the same read-only filesystem through readback and teardown. [systemd execution environment](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#PrivateMounts=)
· [Linux mount namespace and propagation rules](https://man7.org/linux/man-pages/man7/mount_namespaces.7.html)

The pinned v0.2.20 ELF names `/lib64/ld-linux-x86-64.so.2` as its
interpreter and directly needs `libgcc_s.so.1`, `libm.so.6`,
`libc.so.6` and `ld-linux-x86-64.so.2`. It contains neither
`DT_RPATH` nor `DT_RUNPATH`. The hosted SQLite and BLAKE3 smoke used
Ubuntu image `20261129.29.1`, the image of the earlier checkout proof.
Expected bytes for the additional GCC and SQLite libraries come from
matching Ubuntu package contents with the published runner-image SBOM.
The service checks the live files, loader aliases, and the mapped
interpreter and SQLite identities before admitting the worker. [Hosted compatibility run](https://github.com/Ryan-AI-Studios/ledgerful-verification/actions/runs/49206539084)
· [Runner image SBOM release](https://github.com/actions/runner-images/releases/tag/ubuntu24%2F20261129.29)

## Database readback

The settled v0.2.20 recipe writes `state/state/ledger.db` inside the
generated arm. The draft descriptor bridge checks the original mounted
reservation, reads only the held database file, and verifies exact
bytes across both checkpoints. A remaining SQLite sidecar causes the
proof to refuse. The library checks the held SQLite image in memory
for the pinned source HEAD, file content hashes and the two fixture
functions. v0.2.20 stores these free functions under bare
`qualified_name` values.

Portable tests exercise the launch and descriptor contracts, fixture
staging and readback. A composed check read both expected symbols from
fabricated SQLite images in both supported journal modes. The hosted
assay must observe a real generated database after worker exit and
cgroup settlement, and before removal of the held checkout.

The public summary contains the generated fixture and index identities,
database byte count and digest, expected symbol rows and the SQLite header
normalization result. The launcher checks the journal's original service
identity and timing inside the job. The upload includes only the
generated summary.

## First hosted attempt

The workflow admits the original branch creation on the fixed public
repository and its first attempt. Review the exact assembled source and
confirm the required runner image before publishing the root commit. The
hosted job must verify the live service, runner files, generated index and
teardown before it uploads the bounded summary.
