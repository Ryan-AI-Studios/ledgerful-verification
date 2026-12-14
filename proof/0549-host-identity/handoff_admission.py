"""Pure Windows-side gate for a signed generated setup observation."""

from dataclasses import dataclass
from hashlib import sha256
import json
from threading import Lock
from time import monotonic_ns
from typing import Callable

from setup_handoff import (
    HandoffPolicy, JobReadback, MAX_PAYLOAD_BYTES, ObserverReadback,
    RunnerRelease, SetupReadback, VerifiedRequest, WaitStepReadback, reconstruct_payload,
)


MAX_SIGNATURE_BYTES = 16384


class AdmissionClosed(ValueError):
    """A fixed refusal reason that contains no input bytes or verifier details."""


@dataclass(frozen=True)
class AdmittedSetup:
    payload_sha256: str
    step_number: int
    log_sha256: str
    log_size: int
    release: RunnerRelease


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AdmissionClosed("duplicate signed field")
        result[key] = value
    return result


def _reject_noninteger(_value):
    raise AdmissionClosed("invalid signed JSON number")


class WindowsHandoffAdmission:
    """Check one waiting job's signed message and admit it once per gate instance.

    ``verify_signature`` is the trusted, already pinned detached-signature
    verifier. It must authenticate the observer and the exact two byte
    strings under the provided local monotonic deadline. The seam returns
    exactly True after the verifier has settled. It never supplies policy.
    """

    def __init__(
        self,
        *,
        request: VerifiedRequest,
        release: RunnerRelease,
        policy: HandoffPolicy,
        setup_step_number: int,
        wait_started_ns: int,
        deadline_ns: int,
        verify_signature: Callable[[bytes, bytes, int], bool],
        clock_ns: Callable[[], int] = monotonic_ns,
    ):
        if (type(request) is not VerifiedRequest or type(release) is not RunnerRelease
                or type(policy) is not HandoffPolicy or type(policy.wait_step_number) is not int
                or type(setup_step_number) is not int or not 0 < setup_step_number < policy.wait_step_number
                or type(wait_started_ns) is not int or type(deadline_ns) is not int
                or not 0 <= wait_started_ns < deadline_ns
                or not callable(verify_signature) or not callable(clock_ns)):
            raise AdmissionClosed("invalid independent admission inputs")
        self._request = request
        self._release = release
        self._policy = policy
        self._setup_step_number = setup_step_number
        self._deadline_ns = deadline_ns
        self._verify_signature = verify_signature
        self._clock_ns = clock_ns
        self._last_ns = wait_started_ns
        self._lock = Lock()
        self._closed = None

    def _check_wait(self):
        # The caller holds the gate lock when sampling or sealing the wait.
        if self._closed is not None:
            raise AdmissionClosed(self._closed)
        try:
            current = self._clock_ns()
        except Exception:
            current = None
        if type(current) is not int or current < self._last_ns:
            self._closed = "invalid local monotonic clock"
        elif current >= self._deadline_ns:
            self._closed = "local wait expired"
        if self._closed is not None:
            raise AdmissionClosed(self._closed)
        self._last_ns = current

    def _signed_setup(self, raw):
        try:
            decoded = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                                 parse_float=_reject_noninteger, parse_constant=_reject_noninteger)
            setup = decoded["setup"]
            stamps = decoded["observer_utc_ms"]
            job = self._request.job
            wait = WaitStepReadback(self._policy.wait_step_number, self._policy.wait_step_name,
                                    "in_progress")
            observer = ObserverReadback(
                request_verified_ms=stamps["request_verified"],
                before=JobReadback(job, "in_progress", stamps["job_before"], wait),
                setup=SetupReadback(job, self._setup_step_number, "Set up job", "completed", "success",
                                    setup["log_sha256"], setup["log_size"], stamps["log_downloaded"],
                                    self._release),
                after=JobReadback(job, "in_progress", stamps["job_after"], wait),
            )
            expected = reconstruct_payload(self._request, self._release, observer, self._policy,
                                           issued_ms=stamps["issued"], expires_ms=stamps["expires"])
        except AdmissionClosed:
            raise
        except (ValueError, TypeError, KeyError, RecursionError):
            raise AdmissionClosed("invalid signed handoff") from None
        if raw != expected:
            raise AdmissionClosed("signed bytes differ from expected canonical handoff")
        return AdmittedSetup(sha256(raw).hexdigest(), observer.setup.step_number,
                             observer.setup.log_sha256, observer.setup.log_size, self._release)

    def admit(self, raw: bytes, signature: bytes) -> AdmittedSetup:
        """Return verified setup evidence once while the independent local wait is open."""
        with self._lock:
            self._check_wait()
        if (type(raw) is not bytes or not 0 < len(raw) <= MAX_PAYLOAD_BYTES
                or type(signature) is not bytes or not 0 < len(signature) <= MAX_SIGNATURE_BYTES):
            raise AdmissionClosed("invalid signature or payload byte bound")

        try:
            verified = self._verify_signature(raw, signature, self._deadline_ns)
        except Exception:
            raise AdmissionClosed("detached signature verification failed") from None
        if verified is not True:
            raise AdmissionClosed("detached signature verification failed")

        with self._lock:
            self._check_wait()
        setup = self._signed_setup(raw)
        with self._lock:
            self._check_wait()
            self._closed = "handoff already admitted"
            return setup
