"""The rollout mode and the user reachability state of the v0.4 shadow output."""

from __future__ import annotations

from typing import Callable

SAML_GROUP_ELIGIBILITY_MODE_EXPANDED = "expanded"
SAML_GROUP_ELIGIBILITY_MODE_SHADOW = "shadow"
SAML_GROUP_ELIGIBILITY_MODES = frozenset(
    {
        SAML_GROUP_ELIGIBILITY_MODE_EXPANDED,
        SAML_GROUP_ELIGIBILITY_MODE_SHADOW,
    }
)


def parse_saml_group_eligibility_mode(value: object) -> str:
    """Return one supported producer mode, rejecting accidental cutover values."""

    if not isinstance(value, str) or value not in SAML_GROUP_ELIGIBILITY_MODES:
        raise ValueError("saml_group_eligibility_mode must be expanded or shadow")
    return value


def configured_saml_group_eligibility_mode(
    config_get: Callable[[str], object | None],
) -> str:
    """Read canonical and legacy DLT config paths with an expanded default."""

    value = config_get("sources.okta.saml_group_eligibility_mode")
    if value is None:
        value = config_get("sources.source.okta.saml_group_eligibility_mode")
    return parse_saml_group_eligibility_mode(
        SAML_GROUP_ELIGIBILITY_MODE_EXPANDED if value is None else value
    )


def saml_principal_reachability_state(status: str | None) -> str:
    """Map native Okta lifecycle state to the registered v0.4 vocabulary."""

    if status in {"ACTIVE", "PROVISIONED", "PASSWORD_EXPIRED", "RECOVERY"}:
        return "enabled"
    if status in {"LOCKED_OUT", "SUSPENDED", "DEPROVISIONED", "STAGED"}:
        return "blocked"
    return "unknown"
