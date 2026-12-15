# Retained telemetry EZBR proof

This one-shot GitHub Actions proof on `proof/telemetry-ezbr-retained`
rebuilds the same telemetry EZBR bundle from the public frontend draft at
`5eb9559a8ccd238c519847ef35960b6b3478fbca` and verifies six telemetry
function blobs against Git object IDs. It still uses no Supabase account,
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
cache and read-only copy of the original function and lock. Both cold
builds must resolve all 15 package metadata records and fetch all 15
archives. Each has its own empty cache, output directory, and loopback
network namespace. A third build starts with another empty cache and a
copy of the lock with only the SDK's expected integrity changed. It must
report that exact integrity mismatch during npm metadata resolution and
produce no bundle. [Docker network isolation](https://docs.docker.com/engine/network/drivers/none)
· [Shared container networks](https://docs.docker.com/engine/network/#container-networks)

The ESZIP reader checks both bundles' framing, checksums, and npm graph
against the original lock. The offline probe boots the first bundle in
its own loopback-only container and requires the handler's `401` response
without a token. Package paths and exact file bytes inside the bundled
virtual filesystem remain unverified.
[Pinned ESZIP format](https://github.com/supabase/eszip/blob/45d5a22e8629170a6cb7d3c25d1e676c084a126f/src/v2.rs)

If the raw bundles differ, the run fails and uploads a hold receipt with
both SHA-256 digests. If the raw bundles match, Node.js 24.24.0 prepends
the ASCII `EZBR` marker to a Brotli quality 6 encoding of the first bundle.
A separate verifier decompresses the payload and requires every byte to
match the retained ESZIP. The receipt records the raw SHA-256 and the
SHA-256 of the entire prefixed envelope. The run pins the expected raw
ESZIP size and SHA-256 (`5697390` bytes,
`5c79941267241b77577a0a00b59fce2ce89a88db546f9246c39ecfdd06d151dd`)
and envelope size and SHA-256 (`825942` bytes,
`1f059e4051226ff163823c203ad01c175eeab08671ade813385541ee6558f233`);
any mismatch fails the run and uploads only the hold receipt. [Supabase CLI v3.6.0 encoding](https://github.com/supabase/cli/blob/24b49f242c9fbf3a268f0b47cc15de8278f225b5/apps/cli/src/shared/functions/deploy.ts#L1589-L1614)

After the envelope matches its pins it is copied to a fresh directory
under the runner temp directory and re-hashed against the pinned size and
SHA-256. The copy is removed unless every later check also passes. Only
then is it uploaded as the one-day `telemetry-ezbr-envelope` artifact, a
ZIP that stores the file without compression, in addition to the bounded
JSON receipt. The receipt
records whether the envelope was retained (`retained_envelope`). The proof
establishes local envelope construction and decoding. Managed deployment
admission remains unverified by this run.
