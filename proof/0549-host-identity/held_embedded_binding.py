"""Compare the held Authenticode message with WinTrust's primary state."""

from held_cms_context import CmsContextRefused, observe_held_cms_context
from held_system32_path import HeldPathMismatch, HeldPathRefused, observe_with_bound_system32_path
from held_wintrust_observation import observe_embedded_provider


FINGERPRINT_LIMITS = {
    "encoded_signer": 1024 * 1024,
    "signed_content": 1024 * 1024,
    "leaf_der": 1024 * 1024,
    "signature_value": 16 * 1024,
}
PATH_REFUSALS = (
    "wrong_path_with_held_file",
    "wrong_held_file_with_path",
)
REFUSAL_STAGES = {
    11: "held CMS context",
    12: "original file and full path",
    13: "WinTrust context or final file recheck",
    14: "path mismatch controls",
}


class EmbeddedBindingRefused(ValueError):
    def __init__(self, code):
        super().__init__(REFUSAL_STAGES[code])
        self.code = code


def _path(role):
    return r"C:\Windows\System32" + "\\" + role


def observe_primary_binding(reader, original, role, entry):
    try:
        cms = observe_held_cms_context(reader, original, entry)
    except CmsContextRefused:
        raise EmbeddedBindingRefused(11) from None
    started = False

    def verify(path):
        nonlocal started
        started = True
        return observe_embedded_provider(reader, original, path, cms)

    try:
        provider = observe_with_bound_system32_path(reader, original, role, _path(role), verify)
    except HeldPathRefused:
        raise EmbeddedBindingRefused(13 if started else 12) from None
    result = {
        "entry_sha256": cms.entry_sha256,
        "provider_status": provider.provider_status,
        "verified_signature_index": 0,
        "provider_secondary_signature_count": provider.provider_secondary_signature_count,
    }
    for field in FINGERPRINT_LIMITS:
        result[f"{field}_sha256"] = getattr(cms, f"{field}_sha256")
        result[f"{field}_bytes"] = getattr(cms, f"{field}_bytes")
    return result


def verify_path_refusals(first, first_identity, first_role, second, second_role):
    def unexpected_callback(_path):
        raise ValueError("path mismatch reached the provider callback")

    probes = (
        (first, _path(second_role), "requested-role-path"),
        (second, _path(first_role), "original-handle-identity"),
    )
    for reader, requested_path, expected_reason in probes:
        try:
            observe_with_bound_system32_path(
                reader, first_identity, first_role, requested_path, unexpected_callback,
            )
        except HeldPathMismatch as error:
            if error.reason != expected_reason:
                raise EmbeddedBindingRefused(14) from None
            continue
        except HeldPathRefused:
            raise EmbeddedBindingRefused(14) from None
        raise EmbeddedBindingRefused(14)
    return dict.fromkeys(PATH_REFUSALS, True)
