# Generated 0549 Windows handoff witness

A single push to the designated proof branch starts two independent workflows.
The Windows job uploads a generated nonce request and waits. The Ubuntu
observer verifies the original job, request upload and archive, then reads
the provider's completed setup-step log while the exact Windows wait step is
active before and after the read. It binds the result to the pinned runner
image release. The observer alone requests an OIDC attestation for the exact
handoff digest and uploads its detached bundle with the payload.

The original Windows job verifies the exact observer workflow, source commit,
run and attempt, then binds the authenticated handoff to its own request and
nonce. The workflow checks refusal of a modified subject, admits the original
subject once, checks refusal of a second admission and creates one inert text
sentinel. The result includes the matched run, job and artifact identities,
setup-log and payload digests, and refusal outcomes.

This proof measures live signed transport during a single original Windows
job. Native checkout, MinGit, the protected proof fixture, the benchmark
cohort and Phase B have separate gates. The workflows' authorization is
limited to the public proof repository, the named branch, the repository
owner's original push, and this generated scope.
