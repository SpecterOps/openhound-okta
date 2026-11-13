from pathlib import Path
from typing import Any, Final, cast

import dlt
from dlt.common.configuration import inject_section, resolve_configuration
from dlt.extract.pipe_iterator import PipeIterator
from dlt.extract.source import DltSource
from openhound.core.app import OpenHound
from openhound.core.collect import CollectContext
from openhound.core.convert import ConvertContext
from openhound.core.preproc import PreProcContext

from openhound_okta.auth import CREDENTIALS_SECTIONS, OktaCredentials
from openhound_okta.lookup import OktaLookup
from openhound_okta.node_counts import COUNTED_NODE_KINDS, print_projected_nodes
from openhound_okta.saml_eligibility import configured_saml_group_eligibility_mode
from openhound_okta.telemetry import TelemetrySettings, build_telemetry
from openhound_okta.transforms import transforms

app = OpenHound("okta", help="OpenGraph collector for Okta")

_TELEMETRY_CONFIG_PREFIX = "sources.source.okta.telemetry"

_NODE_COUNTS_ONLY_CONFIG_KEY: Final[str] = "sources.source.okta.node_counts_only"


def node_counts_only_enabled() -> bool:
    """Report whether collect should only project the node counts."""
    return dlt.config.get(_NODE_COUNTS_ONLY_CONFIG_KEY, bool) is True


def _telemetry_settings_from_config() -> TelemetrySettings:
    enabled = dlt.config.get(f"{_TELEMETRY_CONFIG_PREFIX}.enabled", bool)
    if not enabled:
        return TelemetrySettings()

    fields: tuple[tuple[str, type[Any]], ...] = (
        ("output_directory", str),
        ("reporting_interval_seconds", float),
        ("max_file_bytes", int),
        ("max_interval_records", int),
        ("queue_capacity", int),
    )
    values: dict[str, Any] = {
        name: value
        for name, expected_type in fields
        if (
            value := dlt.config.get(f"{_TELEMETRY_CONFIG_PREFIX}.{name}", expected_type)
        )
        is not None
    }
    values["enabled"] = True
    return TelemetrySettings.from_mapping(values)


def _extract_performance_settings_from_source(
    source: DltSource,
) -> dict[str, int]:
    # DLT resolves PipeIteratorConfiguration inside this source context. Reuse
    # the same spec and context so scoped overrides and defaults cannot drift
    # from the values used to construct DLT's worker pool.
    with inject_section(source._get_config_section_context()):
        config = resolve_configuration(PipeIterator.PipeIteratorConfiguration())
    return {
        "extract_workers": config.workers,
        "extract_max_parallel_items": config.max_parallel_items,
    }


def _tenant_domain_from_config() -> str:
    """Derive the tenant domain from the configured Okta base URL.

    DLT resolves source environment variables under sources.okta, while existing
    secrets.toml bundles use sources.source.okta, so both keys are checked. The
    URL itself is validated by the credentials spec, which keeps a single rule
    for what a usable Okta base URL is.

    Returns:
        The case-folded hostname of the Okta org.

    Raises:
        ValueError: No base URL is configured, or it is not a valid HTTPS URL.
    """
    canonical_key: str = ".".join((*CREDENTIALS_SECTIONS, "base_url"))
    base_url: str | None = dlt.secrets.get(
        "sources.okta.credentials.base_url"
    ) or dlt.secrets.get(canonical_key)
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("Okta base URL must be configured and use HTTPS")
    return OktaCredentials(base_url=base_url).tenant_domain


def _saml_group_eligibility_mode_from_config() -> str:
    """Return the explicit producer mode used for conversion extras."""

    return configured_saml_group_eligibility_mode(dlt.config.get)


@app.collect()
def collect(ctx: CollectContext) -> DltSource:
    """Register a Typer CLI command that collects Okta resources and stores them (filtered) on disk.

    Args:
        ctx (CollectContext): Returns DLT pipeline context.
    """
    from openhound_okta.source import source as okta_source

    # Read the node_counts_only setting from config.toml or its
    # SOURCES__SOURCE__OKTA__NODE_COUNTS_ONLY environment variable.
    node_counts_only = node_counts_only_enabled()

    telemetry = build_telemetry(
        _telemetry_settings_from_config(),
        collection_output=Path(ctx.pipeline.output_path),
    )
    try:
        source_method = okta_source(telemetry=telemetry)
    except BaseException as error:
        telemetry.finish("incomplete", error)
        raise
    if telemetry.active:
        try:
            effective_settings = _extract_performance_settings_from_source(
                source_method
            )
        except Exception:
            pass
        else:
            telemetry.set_effective_settings(effective_settings)
    if node_counts_only:
        # Keep only the resources whose rows become nodes. The deselected ones
        # (memberships, assignments, factors, ...) only feed edges or node
        # properties, so their endpoints are never requested.
        source_method = source_method.with_resources(
            *(name for name in source_method.resources if name in COUNTED_NODE_KINDS)
        )

    original_run = ctx.pipeline.run

    def run_with_telemetry(source_object: DltSource, **kwargs):
        try:
            result = original_run(source_object, **kwargs)
        except BaseException as error:
            telemetry.finish("incomplete", error)
            raise
        telemetry.finish("complete")
        if node_counts_only:
            # A run that collected no rows at all has no normalize step.
            normalized = ctx.pipeline.pipeline.last_trace.last_normalize_info
            print_projected_nodes(normalized.row_counts if normalized else {})
        return result

    ctx.pipeline.run = run_with_telemetry  # type: ignore[method-assign]
    return source_method


@app.convert(lookup=OktaLookup)
def convert(ctx: ConvertContext):
    """Register a Typer CLI command that converts previously collected Okta resources into OpenGraph nodes and edges.

    Args:
        ctx (ConvertContext): Returns DLT pipeline context.
    """
    from openhound_okta.source import source as okta_source

    tenant_domain = _tenant_domain_from_config()
    saml_group_eligibility_mode = _saml_group_eligibility_mode_from_config()
    # ConvertContext.lookup is annotated as Callable upstream, but openhound
    # assigns the instantiated lookup session (or None) to it.
    lookup = cast("OktaLookup | None", ctx.lookup)
    if lookup is not None:
        lookup.tenant_domain = tenant_domain
    return okta_source(), {
        "tenant": tenant_domain,
        "saml_group_eligibility_mode": saml_group_eligibility_mode,
    }


def preprocessing_resources() -> dict[str, str]:
    """Map collected Okta resources into their preprocessing tables."""
    return {
        "organization": "organization",
        "users": "users",
        "user_factors": "user_factors",
        "groups": "groups",
        "group_memberships": "group_memberships",
        "group_assigned_apps": "group_assigned_apps",
        "applications": "applications",
        "application_grants": "application_grants",
        "application_users": "application_users",
        "api_services": "api_services",
        "saml_federation_providers": "saml_federation_providers",
        "saml_issuers": "saml_issuers",
        "saml_assertion_consumer_services": "saml_assertion_consumer_services",
        "saml_claim_mappings": "saml_claim_mappings",
        "saml_service_providers": "saml_service_providers",
        "saml_account_resolution_rules": "saml_account_resolution_rules",
        "saml_account_resolution_fields": "saml_account_resolution_fields",
        "saml_trusted_issuers": "saml_trusted_issuers",
        "saml_sp_assertion_consumer_services": "saml_sp_assertion_consumer_services",
        "application_secrets": "application_secrets",
        "api_service_secrets": "api_service_secrets",
        "devices": "devices",
        "authorization_servers": "authorization_servers",
        "identity_providers": "identity_providers",
        "identity_provider_users": "identity_provider_users",
        "policies": "policies",
        "resources": "resources",
        "resource_set_role_assignments": "resource_set_role_assignments",
        "privileged_users": "privileged_users",
        "user_role_assignments": "user_role_assignments",
        "group_role_assignments": "group_role_assignments",
        "client_role_assignments": "client_role_assignments",
        "custom_role_permissions": "custom_role_permissions",
    }


@app.preproc(transformer=transforms)
def preprocess(ctx: PreProcContext):
    return preprocessing_resources()
