"""Private composition seam for the fixed Linux 0549 checkout worker."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import math
import os
import socket
import sys
import time

from generated_checkouts import CustodyError, _reserve_supervisor_workspace
from linux_checkout_settlement import _settle_admitted_payload
from linux_native_supervisor import (
    _WORKER_ENDPOINT_FD, _delegate_reservation, _require_native_linux_supervisor,
    _verify_ready_worker,
)
from linux_workspace_handoff import (
    _new_private_endpoints,
    _offer_reserved_workspace,
    _open_reservation,
    _prepare_fixed_linux_worker_checkouts,
)

_HANDOFF_SECONDS = 1.0
_CAPTURE_LIMIT = 64 * 1024


def _supervise_fixed_linux_checkouts():
    """Join reservation, authenticated handoff and terminal settlement.

    The platform must hold exclusive native process, pipe and leaf ownership
    independently of this function. Its admission context must also retain
    and settle any partial launch that does not reach its yield. The yielded
    body assumes verified direct-process ownership and dedicated placement.
    """
    platform = _require_native_linux_supervisor()
    natural_cutoff = platform.natural_cutoff
    cleanup_deadline = platform.cleanup_deadline
    if not (math.isfinite(natural_cutoff) and math.isfinite(cleanup_deadline)
            and time.monotonic() < natural_cutoff < cleanup_deadline):
        raise CustodyError("0549 launch requires bounded natural and cleanup time")

    scope = _reserve_supervisor_workspace(platform.anchor)
    with ExitStack() as lifetime:
        # The offer's inner context may never enter. Keep these separate
        # handles through even a refused or interrupted offer.
        directories = _open_reservation(scope, lifetime)
        _delegate_reservation(scope, directories, uid=platform.uid, gid=platform.gid)
        supervisor_endpoint, worker_endpoint = _new_private_endpoints(_HANDOFF_SECONDS)
        lifetime.enter_context(supervisor_endpoint)
        lifetime.enter_context(worker_endpoint)
        if time.monotonic() >= natural_cutoff:
            raise CustodyError("0549 natural launch deadline expired before admission")
        with platform.admit_fixed_worker(scope, worker_endpoint, _WORKER_ENDPOINT_FD) as admitted:
            offered = False
            try:
                worker_endpoint.close()
                # IDs are verified from the unreaped direct process while the
                # independently owned leaf and both captures remain in custody.
                peer = _verify_ready_worker(
                    admitted.leaf, admitted.process, uid=platform.uid,
                    gid=platform.gid, cutoff=natural_cutoff,
                )

                # The offer may receive and send. Budget both socket operations.
                remaining = natural_cutoff - time.monotonic()
                if remaining <= 0:
                    raise CustodyError("0549 natural launch deadline expired before handoff")
                supervisor_endpoint.settimeout(min(_HANDOFF_SECONDS, remaining / 2))
                with _offer_reserved_workspace(supervisor_endpoint, scope, admitted_peer=peer):
                    pass
                offered = time.monotonic() < natural_cutoff
            except (CustodyError, OSError):
                pass
            finally:
                try:
                    # Refusal must signal EOF to an admitted worker waiting on the offer.
                    supervisor_endpoint.close()
                finally:
                    cutoff = natural_cutoff if offered else min(natural_cutoff, time.monotonic())
                    settlement = _settle_admitted_payload(
                        admitted.leaf.control_path, admitted.process, cutoff, cleanup_deadline,
                        stdout_limit=_CAPTURE_LIMIT, stderr_limit=_CAPTURE_LIMIT,
                    )

            try:
                scope.preflight()
            except CustodyError:
                return replace(settlement, disposition="retain", reason="reservation-custody-lost")
            if not offered:
                # Carry the terminal observations on refusal, never promote
                # a settled refusal to positive evidence.
                if settlement.disposition == "retain":
                    return settlement
                return replace(settlement, disposition="negative-settled",
                               reason="handoff-refused-or-late")
            return settlement


@contextmanager
def _fixed_linux_worker_checkouts(*, git_pin):
    """Consume the single slot installed by the fixed worker bootstrap."""
    if sys.platform != "linux":
        raise CustodyError("0549 Linux worker bootstrap is unavailable on this platform")

    # Ownership transfers to the socket wrapper. The fixed launcher must
    # map this slot exactly once, across only the initial trusted exec.
    with socket.socket(fileno=_WORKER_ENDPOINT_FD) as endpoint:
        os.set_inheritable(_WORKER_ENDPOINT_FD, False)
        endpoint.settimeout(_HANDOFF_SECONDS)
        with _prepare_fixed_linux_worker_checkouts(endpoint, git_pin=git_pin) as checkouts:
            yield checkouts
