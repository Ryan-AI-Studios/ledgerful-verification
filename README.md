# Generated 0549 Windows system-file publisher match

One owner creation push to `proof/0549-system-publisher-v1` starts a waiting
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
against the exact Microsoft x64 cumulative-update entries. The result
binds the public file projection by SHA-256 before creating the inert
sentinel. Both readers run without an external-service credential.

The scope is generated held-file publisher matching on a GitHub-hosted
runner. Signature trust and loaded module identity require separate
evidence. Prototype materials, the private benchmark, D9 and Phase B
retain their separate gates.
