# Generated telemetry dependency lock

This branch contains a generated fixture for acquiring a Deno 2.9.3 lock.
The generated `index.ts` imports the exact SDK alias and a local module.
The generated `handler_test.ts` imports a pinned Deno standard-library
module and the same local module. The local module exports an invented
marker. The fixture contains no telemetry implementation, inputs, tests,
runtime settings, or credentials.

The original branch-creation run uses a fresh cache to generate the
lock. The Deno commands disable package.json auto-discovery and use
the same explicit function config and lock path. The first cache also
produces a resolved graph for the generated production entrypoint. Its
only direct imports must be the exact npm SDK and the local module.

Before the frozen rerun, the verifier checks the lock's exact SDK pin,
standalone workspace declarations, permitted npm package families and
version scope, and pinned test-library URLs. It verifies the npm
registry signature over each package identity and SRI using pinned
public keys. It accepts the historical registry key only for exact
archive digests reviewed before the run. It then checks each archive's
SHA-512 and SHA-1 against the declared values and inspects tar members
and package metadata for install scripts and native addons. The runner
uses Deno cache and graph inspection without executing the fixture or
third-party modules. Registry signatures bind archive digests to npm's
registry metadata.

A separate empty cache must accept the frozen lock without changing
its SHA-256. The workflow uploads only `deno.lock` and the bounded
`lock-summary.json`. The summary binds the original GitHub run and commit
to the graph digest and records the same lock digest for both distinct
caches. It includes each cache's hashed identifier. The raw graph,
archive and cache contents, and filesystem paths stay outside the upload.

The output is a candidate for an actual product checkout. Match the same
config, dependency edges and package-discovery setting there. Review the
new lock and confirm the product's own frozen graph with a cold cache.
Supabase Edge Runtime behavior and whether its deployment bundler honors
the lock require separate proof.

[Deno 2.9.3 package discovery](https://github.com/denoland/deno/blob/v2.9.3/libs/resolver/factory.rs#L615-L630)
· [Deno frozen lockfile behavior](https://docs.deno.com/examples/dependency_lockfile_tutorial/)
· [npm registry signatures](https://docs.npmjs.com/about-registry-signatures/)
