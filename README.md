# Credential-free website Preview build

This standalone GitHub Actions branch exercises the normal Vercel build
command at the independently reviewed public website dependency head
`6e35bdc541bc925f3cc602b2d31575e3023d5d77`. The step supplies a local
project file with synthetic coordinates and public settings, then verifies
the build ID, Preview indexing, CSP and prebuilt output structure.

The pinned CLI sends its API calls to a rejecting loopback server. The
diagnostic requires an observed denied startup account lookup and zero
other requests through the CLI's API client. It checks that the project
file has the same bytes after the build. Public dependency and font
fetches remain available. The job logs a bounded verdict with source and
output configuration digests. Artifact authentication, transfer and
immutable runtime smoke belong to the later protected Preview path.

[Website dependency PR](https://github.com/Ryan-AI-Studios/ledgerful-web/pull/139)
· [Vercel CLI source](https://github.com/vercel/vercel/blob/vercel%4058.1.0/packages/cli/src/commands/build/index.ts)
