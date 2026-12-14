# Generated telemetry Edge Runtime smoke

One original branch-creation run qualifies the local runtime on an
isolated GitHub-hosted Ubuntu runner. The exact public frontend commit, tree,
function and migration bytes are checked before startup. The test copies the
function entrypoint, handler, Deno config and lock, and the local npm
configuration without modifying them. It applies the five public migrations.
The generated local stack config retains the product's verified telemetry
entrypoint, import map, JWT setting, and Edge Runtime policy.

The workflow verifies the Supabase CLI v3.6.0 archive digest before executing
it. The CLI selects Edge Runtime v1.81.0. Docker pulls the content-addressed
Linux amd64 manifest on the original run, and the smoke checks the image ID
on the actual running container. The owned bridge and the local JWT, ingest,
and quota credentials are generated for the run. The quota service is an
in-process HTTP fixture on that bridge. Postgres, the API gateway, PostgREST,
and Edge Runtime are real services. CLI telemetry and the update check are
disabled.

The function must return its own method refusal on a readiness request.
A missing ingest credential must be refused before quota handling, the
authorized request must write exactly its generated payload, and an
unavailable limiter must refuse a separate authorized request. Readback
queries only the three generated telemetry UUIDs. The migration readback
checks the five expected public versions. Cleanup targets the exact
temporary project, checks that its containers, volumes and network are
gone, and removes the temporary credential configuration before upload.
The single public JSON summary reports the pinned identities and verified
results without rows, credentials, addresses or raw logs.

This proof concerns the local Edge Runtime. The managed deployment
bundler's lock handling and deployed Supabase behavior require separate
qualification.

[Frontend source](https://github.com/Ryan-AI-Studios/ledgerful-frontend/tree/5eb9559a8ccd238c519847ef35960b6b3478fbca/supabase)
· [CLI v3.6.0 release](https://github.com/supabase/cli/releases/tag/v3.6.0)
· [CLI service image pins](https://github.com/supabase/cli/blob/v3.6.0/apps/cli/src/shared/services/Dockerfile)
· [CLI Edge Runtime startup](https://github.com/supabase/cli/blob/v3.6.0/apps/cli/src/commands/start/services/edge-runtime.service.ts)
· [Edge Runtime v1.81.0 release](https://github.com/supabase/edge-runtime/releases/tag/v1.81.0)
