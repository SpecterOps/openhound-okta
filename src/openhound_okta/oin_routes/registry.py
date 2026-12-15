from collections.abc import Iterable, Mapping
from datetime import date
from typing import Any

from .catalog import OIN_NAME_ID_FORMAT_DEFAULTS, OIN_ROUTE_PROFILES
from .contract import NameIdFormatDefault, OinRouteProvider, OinRouteResolution
from .resolvers import CUSTOM_ROUTE_PROVIDERS


def _check_evidence(
    name: str, evidence_references: tuple[str, ...], evidence_reviewed_at: str
) -> None:
    """Reject an entry with no evidence or an invalid review date."""
    if not evidence_references:
        raise ValueError(f"{name} lacks evidence references")
    try:
        date.fromisoformat(evidence_reviewed_at)
    except ValueError as error:
        raise ValueError(f"{name} has an invalid review date") from error


def build_registry(
    providers: Iterable[OinRouteProvider],
) -> dict[str, OinRouteProvider]:
    registry: dict[str, OinRouteProvider] = {}
    profile_ids: set[str] = set()
    for provider in providers:
        if provider.profile_id in profile_ids:
            raise ValueError(f"duplicate OIN route profile ID: {provider.profile_id}")
        profile_ids.add(provider.profile_id)
        _check_evidence(
            f"OIN route profile {provider.profile_id}",
            provider.evidence_references,
            provider.evidence_reviewed_at,
        )
        for app_key in provider.app_keys:
            if not app_key:
                raise ValueError(
                    f"OIN route profile {provider.profile_id} has an empty app key"
                )
            if app_key in registry:
                raise ValueError(f"duplicate OIN route app key: {app_key}")
            registry[app_key] = provider
    return registry


OIN_ROUTE_PROVIDERS: tuple[OinRouteProvider, ...] = (
    *OIN_ROUTE_PROFILES,
    *CUSTOM_ROUTE_PROVIDERS,
)
OIN_ROUTE_REGISTRY = build_registry(OIN_ROUTE_PROVIDERS)


def build_name_id_format_defaults(
    defaults: Iterable[NameIdFormatDefault],
) -> dict[str, str]:
    """Map each application key to its default NameID Format, after the evidence checks."""
    formats: dict[str, str] = {}
    for default in defaults:
        if default.app_key in formats:
            raise ValueError(f"duplicate OIN NameID Format default: {default.app_key}")
        _check_evidence(
            f"OIN NameID Format default {default.app_key}",
            default.evidence_references,
            default.evidence_reviewed_at,
        )
        formats[default.app_key] = default.name_id_format
    return formats


OIN_NAME_ID_FORMATS = build_name_id_format_defaults(OIN_NAME_ID_FORMAT_DEFAULTS)


def default_name_id_format(app_name: Any) -> str | None:
    """Return the NameID Format that Okta sends for an application type that has none configured.

    None means the catalog has no entry: a custom application, or an OIN
    application with no evidence. The format is then not known.
    """
    return OIN_NAME_ID_FORMATS.get(app_name) if isinstance(app_name, str) else None


def resolve_oin_routes(
    app_name: Any,
    app_settings: Mapping[str, Any],
) -> OinRouteResolution:
    provider = OIN_ROUTE_REGISTRY.get(app_name) if isinstance(app_name, str) else None
    return provider.resolve(app_settings) if provider else OinRouteResolution()
