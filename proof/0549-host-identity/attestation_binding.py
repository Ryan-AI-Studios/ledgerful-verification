"""Bind cryptographically verified GitHub provenance to a generated handoff."""

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path


ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE = "https://slsa.dev/provenance/v1"
MAX_VERIFIER_OUTPUT = 128 * 1024


class AttestationError(ValueError):
    """The verifier result does not identify the authorized observer."""


@dataclass(frozen=True)
class ObserverPin:
    repository: str
    repository_id: str
    source_ref: str
    source_commit: str
    signer_workflow: str
    signer_ref: str
    signer_commit: str
    observer_run: int
    observer_attempt: int
    subject_name: str


def verifier_args(gh: Path, artifact: Path, pin: ObserverPin, *, bundle: Path | None = None):
    """Build the fixed verifier invocation. The caller owns binary and input custody."""
    if not gh.is_absolute() or not artifact.is_absolute() or artifact.name != pin.subject_name:
        raise AttestationError("unbound verifier or subject path")
    args = [
        str(gh), "attestation", "verify", str(artifact),
        "--repo", pin.repository, "--cert-oidc-issuer", ISSUER,
        "--predicate-type", PREDICATE, "--deny-self-hosted-runners",
        "--signer-workflow", pin.signer_workflow, "--signer-digest", pin.signer_commit,
        "--source-ref", pin.source_ref, "--source-digest", pin.source_commit,
        "--format", "json",
    ]
    if bundle is not None:
        if not bundle.is_absolute():
            raise AttestationError("unbound bundle path")
        args.extend(["--bundle", str(bundle)])
    return args


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AttestationError("duplicate verifier result field")
        result[key] = value
    return result


def validate_result(*, exit_code: int, stdout: bytes, subject: bytes, pin: ObserverPin):
    """Check stdout from the exact successful invocation, within the verifier's custody."""
    if type(exit_code) is not int or exit_code != 0:
        raise AttestationError("attestation verification failed")
    if type(stdout) is not bytes or not 0 < len(stdout) <= MAX_VERIFIER_OUTPUT:
        raise AttestationError("invalid verifier output size")
    try:
        output = json.loads(stdout.decode("utf-8"), object_pairs_hook=_unique_object)
        if type(output) is not list or len(output) != 1:
            raise AttestationError("expected one verified provenance result")
        result = output[0]["verificationResult"]
        certificate = result["signature"]["certificate"]
        statement = result["statement"]
        if type(certificate) is not dict or type(statement) is not dict:
            raise AttestationError("invalid verifier result shape")
    except AttestationError:
        raise
    except (ValueError, KeyError, TypeError, RecursionError):
        raise AttestationError("invalid verifier result shape") from None

    run_uri = (f"https://github.com/{pin.repository}/actions/runs/"
               f"{pin.observer_run}/attempts/{pin.observer_attempt}")
    expected = {
        "sourceRepositoryIdentifier": pin.repository_id,
        "sourceRepositoryRef": pin.source_ref,
        "sourceRepositoryDigest": pin.source_commit,
        "buildSignerURI": f"https://github.com/{pin.signer_workflow}@{pin.signer_ref}",
        "buildSignerDigest": pin.signer_commit,
        "runInvocationURI": run_uri,
        "runnerEnvironment": "github-hosted",
    }
    for field, value in expected.items():
        if certificate.get(field) != value:
            raise AttestationError(f"unexpected observer certificate {field}")

    expected_subject = {"name": pin.subject_name, "digest": {"sha256": sha256(subject).hexdigest()}}
    if statement.get("predicateType") != PREDICATE or statement.get("subject") != [expected_subject]:
        raise AttestationError("observer provenance does not bind exactly this subject")
