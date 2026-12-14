"""Prepare, run and verify the protected proof on its hosted launcher."""

from contextlib import ExitStack
from dataclasses import fields
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
import time

from protected_index_release_provision import CUSTODY, VerifiedProvenance

from . import install_closure, launch_receipt, mount_custody
from .native_layout import activate_layout, prepare_native_layout
from .run_index import run_index
from .service_entry import _unique

ARCHIVE = "ledgerful-x86_64-unknown-linux-gnu.tar.gz"
ARCHIVE_BYTES = 31_486_429
ARCHIVE_SHA256 = "f37bb0dc5309fa521a19393df8c830b2e502c5f89b392b7c2ef2a629e462ab39"
SNAPSHOT = "release.download"
BUNDLE = "linux-x86_64.github-provenance.bundle.json"
UNIT = launch_receipt.UNIT
RELEASE_DIRECTORY = Path("/run/ledgerful-0550-release")
DELEGATION = Path("/sys/fs/cgroup" + launch_receipt.CGROUP)


class HostError(RuntimeError):
    pass


def _require(condition, message):
    if not condition:
        raise HostError(message)


def _open_input(directory_fd, name):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    return os.open(name, flags, dir_fd=directory_fd)


def _read_authenticated(directory_fd, name, digest):
    with os.fdopen(_open_input(directory_fd, name), "rb") as stream:
        meta = os.fstat(stream.fileno())
        _require(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= 16384, "invalid provider receipt file")
        raw = stream.read(16385)
    _require(len(raw) == meta.st_size and sha256(raw).hexdigest() == digest,
             "provider receipt differs from authenticated step output")
    return raw


def _root_archive(input_fd, control_fd, stack):
    """Copy exactly the authenticated member archive into original root custody."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    hasher = sha256()
    with os.fdopen(_open_input(input_fd, ARCHIVE), "rb") as archive:
        original = os.fstat(archive.fileno())
        _require(stat.S_ISREG(original.st_mode) and original.st_size == ARCHIVE_BYTES,
                 "release archive type or length differs")
        out = os.open(SNAPSHOT, flags, 0o400, dir_fd=control_fd)
        with os.fdopen(out, "wb") as dest:
            remaining = ARCHIVE_BYTES
            while remaining:
                chunk = archive.read(min(1024 * 1024, remaining))
                _require(chunk and dest.write(chunk) == len(chunk), "release snapshot truncated")
                hasher.update(chunk)
                remaining -= len(chunk)
            _require(not archive.read(1) and hasher.hexdigest() == ARCHIVE_SHA256,
                     "release archive bytes differ")
            dest.flush()
            os.fchmod(out, 0o400)
            os.fsync(out)
            written = os.fstat(out)
    fd = _open_input(control_fd, SNAPSHOT)
    stack.callback(os.close, fd)
    actual = os.fstat(fd)
    _require(os.path.samestat(actual, written) and actual.st_uid == actual.st_gid == 0
             and actual.st_nlink == 1 and stat.S_IMODE(actual.st_mode) == 0o400
             and actual.st_size == ARCHIVE_BYTES, "release snapshot name or ownership differs")
    return fd


def _release_unmounted_in_launcher(layout):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    observed = os.open(RELEASE_DIRECTORY, flags)
    try:
        _require(os.path.samestat(os.fstat(observed), os.fstat(layout.release_directory_fd))
                 and mount_custody._fd_mount_id(observed)
                 == mount_custody._fd_mount_id(layout.release_directory_fd),
                 "service release mount propagated into the launcher namespace")
    finally:
        os.close(observed)


def run_host(
    *, source_fd, input_fd, source_manifest, source_manifest_sha256, provider_sha256,
    provenance_sha256, source_sha, source_tree, image_version, custody,
):
    """Run one proof using inputs bound by the independently verified workflow.

    Keep the supplied stack open through cleanup even after an uncertain launch
    refusal. It holds every ephemeral layout and service handle opened here.
    """
    _require(os.path.samestat(os.stat("/proc/1/ns/mnt"), os.stat("/proc/thread-self/ns/mnt")),
             "launcher is outside the system manager mount namespace")
    provider = _read_authenticated(input_fd, "provider-input.json", provider_sha256)
    parsed = json.loads(_read_authenticated(input_fd, "release-provenance.json", provenance_sha256),
                        object_pairs_hook=_unique)
    _require(type(parsed) is dict and parsed.keys() == {field.name for field in fields(VerifiedProvenance)},
             "unexpected verified release receipt fields")
    release = VerifiedProvenance(**parsed)
    print("generated-index-stage: provider-inputs-verified", file=sys.stderr, flush=True)
    layout = prepare_native_layout(custody)
    print("generated-index-stage: native-layout-ready", file=sys.stderr, flush=True)
    closure_sha = install_closure.install_closure(
        source_fd=source_fd, code_root_fd=layout.code_root_fd, source_manifest=source_manifest,
        expected_sha256=source_manifest_sha256,
    )
    print("generated-index-stage: closure-installed", file=sys.stderr, flush=True)
    unit = (install_closure.INSTALL_ROOT / UNIT).read_bytes()
    activate_layout(layout, launcher_pid=os.getpid(), source_sha=source_sha, source_tree=source_tree,
                    closure_sha256=closure_sha, image_version=image_version, unit_bytes=unit)
    print("generated-index-stage: unit-loaded", file=sys.stderr, flush=True)
    bundle = CUSTODY.with_name(BUNDLE).read_bytes()
    _release_unmounted_in_launcher(layout)
    execution = custody.enter_context(ExitStack())
    archive_fd = _root_archive(input_fd, layout.control_fd, execution)
    print("generated-index-stage: release-snapshot-ready", file=sys.stderr, flush=True)
    result = run_index(
        custody=execution, custody_fd=layout.control_fd, provider_raw=provider,
        expected_provider_sha256=provider_sha256, expected_source_sha=source_sha,
        expected_source_tree=source_tree, expected_image_version=image_version,
        mountpoint_identity=layout.release_identity, archive_fd=archive_fd,
        provenance=release, retained_bundle=bundle, deadline=time.monotonic() + 179,
    )
    print("generated-index-stage: result-verified", file=sys.stderr, flush=True)
    execution.close()
    _release_unmounted_in_launcher(layout)
    _require(not os.listdir(layout.anchor_fd), "generated reservation remains after service termination")
    deadline = time.monotonic() + 2
    while os.path.lexists(DELEGATION):
        _require(time.monotonic() < deadline, "systemd delegation remains after service termination")
        time.sleep(0.02)
    print("generated-index-stage: teardown-verified", file=sys.stderr, flush=True)
    return result
