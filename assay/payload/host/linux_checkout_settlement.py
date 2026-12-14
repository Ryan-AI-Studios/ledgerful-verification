"""Private post-launch settlement seam for an already admitted Linux payload."""

from dataclasses import dataclass
from hashlib import sha256
import math
from pathlib import Path
import os
import time
from types import ModuleType


_BOUNDARY_SHA256 = "958b49227c6f758f139bb0cd160373cfc6465e70e49c2e08e49c744a65c73cc4"


@dataclass(frozen=True)
class Settlement:
    disposition: str
    reason: str
    exit_code: int | None = None
    stdout_eof: bool = False
    stderr_eof: bool = False
    payload_empty: bool = False
    kill_attempted: bool = False


def _boundary():
    path = Path(__file__).with_name("linux_inventory_boundary.py")
    source = path.read_bytes()
    if sha256(source).hexdigest() != _BOUNDARY_SHA256:
        raise RuntimeError("pinned Linux boundary differs")
    module = ModuleType("_pinned_linux_inventory_boundary")
    module.__file__ = str(path)
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module


_CHECKOUT_MARKER = b"ledgerful-0549-checkouts-complete-v1\n"


class _CheckoutMarkerCapture:
    def __init__(self):
        self.raw = bytearray()
        self.eof = False
        self.overflow = False

    def consume(self, fd):
        remaining = len(_CHECKOUT_MARKER) - len(self.raw)
        data = os.read(fd, 65536 if self.overflow else remaining + 1)
        if not data:
            self.eof = True
        elif not self.overflow:
            self.raw.extend(data[:remaining])
            self.overflow = len(data) > remaining


def _settle_admitted_payload(
    leaf, process, natural_cutoff, cleanup_deadline, *, stdout_limit, stderr_limit,
    require_checkout_marker=False,
):
    """Settle the outer producer's exclusive leaf and owned direct worker.

    The caller supplies a stable dedicated v2 domain leaf and exclusive pipes
    from a verified launch inside it. The caller prevents migration, concurrent
    admission, and substitution of the leaf throughout settlement and cleanup.
    Both deadlines use the local monotonic clock.
    """
    code = None
    out = err = None
    empty = killed = False
    reason = "natural-cutoff"
    try:
        started = time.monotonic()
        if not (math.isfinite(natural_cutoff) and math.isfinite(cleanup_deadline)
                and natural_cutoff < cleanup_deadline and started < cleanup_deadline):
            return Settlement("retain", "invalid-or-expired-deadlines")
        if any(type(limit) is not int or limit < 0 for limit in (stdout_limit, stderr_limit)):
            return Settlement("retain", "invalid-capture-limit")

        control = _boundary()
        out = _CheckoutMarkerCapture() if require_checkout_marker else control.Capture(stdout_limit)
        err = control.Capture(stderr_limit)
        pipes = {process.stdout.fileno(): out, process.stderr.fileno(): err}
        if len(pipes) != 2:
            return Settlement("retain", "aliased-capture")

        def snapshot(disposition, why):
            return Settlement(disposition, why, code, out.eof, err.eof, empty, killed)

        def observe():
            nonlocal code, empty
            code = process.poll()
            empty = not control.populated(leaf)
            if empty and code is None:
                # Recheck after the cgroup read to allow concurrent direct exit.
                code = process.poll()
                if code is None:
                    raise RuntimeError("direct worker still live after leaf emptied")
            return code is not None and out.eof and err.eof and empty

        while time.monotonic() < natural_cutoff:
            control.pipe_tick(pipes, natural_cutoff)
            settled = observe()
            if time.monotonic() >= natural_cutoff:
                break
            if out.overflow or err.overflow:
                reason = "capture-overflow"
                break
            if settled:
                if code == 0:
                    if require_checkout_marker and out.raw != _CHECKOUT_MARKER:
                        return snapshot("negative-settled", "checkout-marker-differs")
                    if require_checkout_marker and err.receipt()["bytes_retained"] != 0:
                        return snapshot("negative-settled", "checkout-stderr-nonempty")
                    return snapshot("natural-success", "exited-zero")
                return snapshot("negative-settled", "nonzero-exit")

        if time.monotonic() >= cleanup_deadline:
            return snapshot("retain", "cleanup-deadline")
        observe()
        if not empty and time.monotonic() < cleanup_deadline:
            killed = True
            control.populate_file(leaf / "cgroup.kill", 1)

        while time.monotonic() < cleanup_deadline:
            control.pipe_tick(pipes, cleanup_deadline)
            if observe() and time.monotonic() < cleanup_deadline:
                return snapshot("negative-settled", reason)
        return snapshot("retain", "cleanup-deadline")
    except Exception:
        return Settlement("retain", "observation-or-control-error", code,
                          bool(out and out.eof), bool(err and err.eof), empty, killed)
