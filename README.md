# Telemetry ESZIP from a verified npm registry snapshot

This one-shot GitHub Actions proof fetches the public frontend draft at
`5eb9559a8ccd238c519847ef35960b6b3478fbca` and verifies six telemetry
function blobs against Git object IDs. It uses no Supabase account,
project, or credentials.

Deno 2.9.3 verifies the production and test dependency roots against
the frozen lock. A separate host step fetches only the lock's 15 npm
versions over HTTPS. It checks each npm registry signature and archive
SRI, compares dependency metadata with the archived manifests, and
rejects native addons and install hooks. Each generated packument
contains one locked version and points to its verified archive on
loopback. [npm registry signatures](https://docs.npmjs.com/about-registry-signatures/)

Edge Runtime 1.81.0 and Python 3.13.11 are pinned by their Linux amd64
image manifests and config digests. The registry container has only
loopback. The bundler shares that network namespace and uses a fresh
cache and read-only copy of the original function and lock. The positive
build must resolve all 15 packages from the verified registry. A second
build starts with another empty cache and a copy of the lock with only
the SDK's expected integrity changed. It must report that exact
integrity mismatch during npm metadata resolution and produce no
bundle. [Docker network isolation](https://docs.docker.com/engine/network/drivers/none)
· [Shared container networks](https://docs.docker.com/engine/network/#container-networks)

The existing reader checks ESZIP framing and checksums and compares
its npm snapshot with the original lock. The unchanged offline probe
boots the admitted ESZIP in its own loopback-only container and
requires the handler's `401` response without a token. The graph and
payload checksums are covered. Package paths and exact file bytes
inside the bundled virtual filesystem remain unverified.
[Pinned ESZIP format](https://github.com/supabase/eszip/blob/45d5a22e8629170a6cb7d3c25d1e676c084a126f/src/v2.rs)

The workflow uploads one bounded JSON receipt with the source, lock
and image identities, archive and request summaries, ESZIP digest,
negative result, and offline response. It leaves managed provider
admission for a separate test.
