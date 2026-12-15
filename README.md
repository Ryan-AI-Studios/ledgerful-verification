# Generated 0549 Windows embedded provider binding

This v9 root is v8 with a longer allowance for the hosted GitHub CLI identity
check (`gh --version`). The v8 root `2390f8f37b581391e4cb9e29a69932c489278d34`
ended before any observation: that check timed out on the hosted Windows runner.

One owner creation push to `proof/0549-embedded-provider-v9` starts a waiting
Windows job and an independent observer. The observer verifies the
original job and upload, reads the completed runner setup step during the
original wait, selects one of two reviewed image release and servicing KB
pairs, and signs the exact generated handoff. Unknown or changed release
records close the gate.

The Windows job checks the exact signer workflow, source, run, attempt and
its local request. It rejects a modified subject and a replay. After the
single admission it starts the reviewed Windows reader to compare the
native x64 process, registry build and UBR, installed cumulative update,
system role and default directories against the authenticated release and
the reviewed source pins. It publishes only the fixed public projection
and binds its SHA-256 to the original result. A separate isolated reader
uses the same job's verified host receipt to hold and read the three
fixed System32 DLLs. It extracts the fixed file version from each
original handle and matches the version, size and full-file SHA-256
against the exact Microsoft x64 cumulative-update entries. On the same
held handles it records one supported PE certificate entry per role,
decodes that entry's primary Authenticode message and opens a second
read-only handle for the canonical path. WinTrust's reported primary
provider signature, encoded signer, signed content and leaf DER must
match the held CMS fingerprints. Both path mismatch controls must
refuse before the provider callback. The result binds the public
projection by SHA-256 before creating the inert sentinel. Both readers
run without external-service credentials.

When `WinVerifyTrustEx` leaves the verified index unset, this diagnostic
compares WinTrust's selected signer and chain leaf against the held CMS. If
the selected chain probe is unavailable or returns no chain witness, it
falls back to comparing the live primary embedded message against the held
CMS. It can report a fixed outcome across all three held files after closing
the verification states and checking the final file, directory and volume
identities: all three selected-chain matches report 220, all three roles
falling back to a matched primary message report 210, and a mixture of
selected chain and message observations reports 221. A signer receipt
still requires the reported verified index and the original acceptance
checks.

The scope is the primary embedded provider binding under the
cache-only verification settings on that GitHub-hosted runner.
Publisher policy, timestamp and revocation qualification, catalog
membership and loaded module identity require separate evidence.
Prototype materials, the private benchmark, D9 and Phase B retain their
separate gates.
