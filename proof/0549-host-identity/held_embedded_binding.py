"""Compare the held Authenticode message with WinTrust's primary state."""

from held_cms_context import CmsContextRefused, observe_held_cms_context
from held_system32_path import HeldPathMismatch, HeldPathRefused, observe_with_bound_system32_path
from held_wintrust_observation import (
    PrimaryContextRefusal, WintrustObservationRefused, observe_embedded_provider,
)
from provider_message_witness import MESSAGE_WITNESS_DIAGNOSTICS, MessageWitness
from provider_signature_state import SIGNATURE_STATE_DIAGNOSTICS
from selected_chain_witness import CHAIN_WITNESS_DIAGNOSTICS, CHAIN_WITNESS_CODES, ChainWitness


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
HELD_MESSAGE_MATCH_OBSERVED = MessageWitness.MATCH.value
ALL_HELD_MESSAGES_MATCH_OBSERVED = 210
MIXED_HELD_MESSAGE_OBSERVATIONS = 211
SELECTED_CHAIN_MATCH_OBSERVED = CHAIN_WITNESS_CODES[ChainWitness.MATCH]
ALL_SELECTED_CHAINS_MATCH_OBSERVED = 220
MIXED_SELECTED_CHAIN_OBSERVATIONS = 221
COMPLETED_AGGREGATE_DIAGNOSTICS = frozenset({
    ALL_HELD_MESSAGES_MATCH_OBSERVED, MIXED_HELD_MESSAGE_OBSERVATIONS,
    ALL_SELECTED_CHAINS_MATCH_OBSERVED, MIXED_SELECTED_CHAIN_OBSERVATIONS,
})
REFUSAL_STAGES = {
    11: "held CMS context",
    12: "original file and full path",
    13: "final held file path or cleanup",
    14: "path mismatch controls",
    15: "WinTrust request, invocation or original lease",
    16: "WinTrust verification status",
    17: "selected WinTrust state or primary index",
    18: "held and provider fingerprint comparison",
    19: "WinTrust state close",
    20: "borrowed provider message or leaf",
    **{reason.value: f"WinTrust {reason.name.lower().replace('_', ' ')}" for reason in PrimaryContextRefusal},
    **SIGNATURE_STATE_DIAGNOSTICS,
    **MESSAGE_WITNESS_DIAGNOSTICS,
    **CHAIN_WITNESS_DIAGNOSTICS,
    ALL_HELD_MESSAGES_MATCH_OBSERVED: "primary embedded messages matched held CMS for all three roles with verified indexes unreported",
    MIXED_HELD_MESSAGE_OBSERVATIONS: "all three held roles settled with a mixture of signer checks and embedded message observations",
    ALL_SELECTED_CHAINS_MATCH_OBSERVED: "WinTrust selected signer and chain leaf matched held CMS for all three roles with verified indexes unreported",
    MIXED_SELECTED_CHAIN_OBSERVATIONS: "all three held roles settled with a mixture of selected chain observations and other complete checks",
}


class EmbeddedBindingRefused(ValueError):
    def __init__(self, code, status=None):
        super().__init__(REFUSAL_STAGES[code])
        self.code = code
        self.status = status


def _path(role):
    return r"C:\Windows\System32" + "\\" + role


def observe_primary_binding(reader, original, role, entry):
    try:
        cms = observe_held_cms_context(reader, original, entry)
    except CmsContextRefused:
        raise EmbeddedBindingRefused(11) from None
    started = False
    refused = None

    def verify(path):
        nonlocal started, refused
        started = True
        try:
            return observe_embedded_provider(reader, original, path, cms)
        except WintrustObservationRefused as error:
            refused = error
            return None

    try:
        provider = observe_with_bound_system32_path(reader, original, role, _path(role), verify)
    except HeldPathRefused:
        raise EmbeddedBindingRefused(13 if started else 12) from None
    if refused is not None:
        raise EmbeddedBindingRefused(refused.stage, refused.status) from None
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
