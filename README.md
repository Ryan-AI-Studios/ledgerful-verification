# Generated Linux checkout and teardown proof

This workflow checks whether the fixed Linux service can create and remove
isolated checkouts for two generated fixtures. It uses the original
systemd process, journal and cgroup observations to confirm natural exit
and cleanup. The fixtures contain synthetic repositories and source text.
Their six tracked input files match the bytes from the earlier public
checkout proof. [Earlier public run](https://github.com/Ryan-AI-Studios/ledgerful-verification/actions/runs/49071078293)

The exact runner image and runtime hashes are checked before setup. The
runner retains detailed evidence locally and publishes a short summary
with the source and run identity, image, and verified completion and
cleanup results. The published summary omits process and boot identifiers,
journal contents, mount identifiers, and filesystem details.

The proof ends at generated checkout and teardown. Indexing, scanner and
selector results, benchmark comparisons, and forced termination require
separate evidence.

This source uses the [repository license](LICENSE). Additional permissions
are described in the [commercial exception](https://www.ledgerful.dev/COMMERCIAL-EXCEPTION.md).
