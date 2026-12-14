# Frozen telemetry ESZIP proof

This original branch-creation workflow verifies an ESZIP built from the
public frontend draft at `5eb9559a8ccd238c519847ef35960b6b3478fbca`.
It fetches that exact commit and reads six pinned telemetry function
blobs. The workflow uses no Supabase account, project, or credentials.

Deno 2.9.3 verifies the locked entry and test dependency roots in a fresh
cache. Edge Runtime 1.81.0 resolves dependencies separately for its
standalone `bundle` command. The Docker Hub image is pinned by its Linux
amd64 manifest and config digests. The reader checks the ESZIP version and
its section and payload checksums. It compares the embedded npm roots,
package identities and edges with the product lock.
Synthetic controls exercise the supported framing and corruption checks.

A second container boots the exact bundle as its main service. Docker
disables its external network, and the probe confirms that only loopback
is present. A request without the telemetry token must receive the
handler's `401` response. This proves the sealed bundle reached the
handler. The full function runtime and insert path have a separate
isolated stack smoke.

The workflow uploads one `receipt.json` with the proof run, proof and
product Git identities, lock digest, image digests, inspected snapshot,
ESZIP digest, count of nonempty checksummed VFS blobs and offline response.
The embedded npm comparison covers the resolution graph. Package-to-path
mapping and package byte equivalence inside the managed VFS remain
unverified. No ESZIP, source, cache or runner logs are included in the
upload. The workflow has no deployment interaction or deployment admission
claim.

[Supabase ESZIP runtime](https://github.com/supabase/edge-runtime/tree/v1.81.0)
· [Pinned serialization format](https://github.com/supabase/eszip/blob/45d5a22e8629170a6cb7d3c25d1e676c084a126f/src/v2.rs)
