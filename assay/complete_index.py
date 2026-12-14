"""Complete one authenticated expression-exact lease with held result readback."""

from generated_index_issuer import IndexScope
from protected_index_lease import IndexLease
from protected_index_owner import Refusal, _leaf_empty
from protected_index_staging import _mount_id
from protected_index_teardown import IndexTeardown
from readback_public_index import FixtureReadback, MAX_LEDGER_DB_BYTES, read_public_index_snapshot

from .held_index_result import ARM, HeldIndexResult
from .mount_custody import ReleaseMount


def complete_index(*, lease: IndexLease, scope: IndexScope,
                   release_mount: ReleaseMount) -> FixtureReadback:
    """Borrow one issuer-owned lease and return its readback after exact teardown.

    The service loader must supply the pinned issuer, lease, owner, stager,
    teardown and held-byte reader modules on the protected import path.
    The caller authenticates the launch and owns the original descriptors,
    scope stack, exclusive writer and cgroup admission controls, and failure
    handling. Keep those resources until retirement or manager termination.
    """
    if (type(lease) is not IndexLease or type(scope) is not IndexScope
            or type(release_mount) is not ReleaseMount
            or lease.arm != ARM or lease.phase != "unused" or lease.verify_scope is not scope
            or lease.anchor_fd != scope.anchor_fd or lease.reservation_fd != scope.reservation_fd
            or lease.release_anchor_fd != release_mount.fd or lease.cutoff != scope.cutoff
            or lease.host.uid != scope.uid or lease.host.gid != scope.gid):
        raise Refusal("expression index lease, issuer scope or release custody differs")

    release_mount.verify()
    teardown = IndexTeardown(host=lease.host, arm=ARM, reservation=lease.reservation,
                             anchor_fd=lease.anchor_fd, reservation_fd=lease.reservation_fd)
    lease.run()
    worker, leaf = lease.worker, lease.leaf

    def verify_settled_scope():
        if (lease.phase != "finishing" or lease.settled is not True
                or worker is None or leaf is None or lease.worker is not worker or lease.leaf is not leaf
                or worker.pid != lease.pid or worker.poll() != 0 or not _leaf_empty(leaf)):
            raise Refusal("expression index payload is not settled in the held empty leaf")
        release_mount.verify()
        return scope.verify_settled_scope()

    held_result = HeldIndexResult(
        reservation=lease.reservation, reservation_fd=lease.reservation_fd,
        uid=scope.uid, gid=scope.gid, verify_settled_scope=verify_settled_scope,
        mount_id=_mount_id, read_snapshot=read_public_index_snapshot, max_bytes=MAX_LEDGER_DB_BYTES,
    )
    lease.finish(consume_result=held_result, remove_scope=teardown)
    if lease.phase != "retired" or type(held_result.result) is not FixtureReadback:
        raise Refusal("expression index result lacks readback or exact retirement")
    return held_result.result
