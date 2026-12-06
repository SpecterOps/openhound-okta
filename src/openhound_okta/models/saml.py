from collections.abc import Callable, Iterator
from dataclasses import dataclass, field as dc_field, replace
from enum import StrEnum
from functools import cache, cached_property, partial
from itertools import batched
import hashlib
import json
import logging
import re
from typing import Any, Protocol, cast
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import UUID

from openhound.core.asset import BaseAsset, EdgeDef, NodeDef
from openhound.core.models.entries_dataclass import Edge, EdgePath, EdgeProperties
from openhound_saml_producer import NODE_DEFS, Producer
from openhound_saml_producer.contract import ConditionTemplate, NodeKind
from openhound_saml_producer.errors import BuildWarning
from openhound_saml_producer.facts import (
    AccountFact,
    AccountFieldFact,
    AccountResolutionCondition,
    AccountResolutionRuleFact,
    IssuerFact,
    RouteFact,
    ServiceProviderFact,
)
from openhound_saml_producer.account_resolution import render_rule
from openhound_saml_producer.identity import shared_acs_id
from openhound_saml_producer.shared import acs_node, issuer_node
from openhound_saml_producer.sp import (
    account_resolution_field_node,
    account_resolution_rule_node,
    service_provider_edges,
    service_provider_node,
)
from pydantic import BaseModel, ConfigDict, Field, model_validator

from openhound_okta.graph import OktaOwnedEdgePath, OktaNode, OktaNodeProperties
from openhound_okta.kinds import edges as ek
from openhound_okta.kinds import nodes as nk
from openhound_okta.lookup import (
    InboundSamlAccount,
    InboundSamlLink,
    InboundSamlProvider,
    OktaLookup,
)
from openhound_okta.main import app
from openhound_okta.oin_routes import SamlRouteEvidence, resolve_oin_routes
from openhound_okta.app_names import AppName
from openhound_okta.saml_aws_account_federation import (
    ROLE_ATTRIBUTE,
    ROLE_ORIGIN,
    ROLE_SESSION_NAME_ATTRIBUTE,
    ROLE_SESSION_NAME_ORIGIN,
    AwsFederationSettings,
    AwsRoleSources,
    IncompleteReason,
    UNREADABLE_GROUPS,
    RoleValue,
    role_value,
)
from openhound_okta.saml_eligibility import (
    SAML_GROUP_ELIGIBILITY_MODE_SHADOW,
    SAML_V0_4_CONTRACT_VERSION,
)
from openhound_okta.saml_group_expression import (
    MembershipCheck,
    evaluate_group_tests,
    parse_fixed_value,
    parse_group_tests,
)
from openhound_okta.utils.entra_tenant import EntraTenantIdResolver


logger = logging.getLogger(__name__)
INBOUND_PRODUCER = Producer(
    name="okta",
    extension="openhound-okta",
    prefix="okta_",
    technology="okta",
    source_kind="SAML",
)
SAML_CONTRACT_VERSION = "opengraph-saml-v0.3.0"
ACCOUNT_RESOLUTION_PROFILE = "saml_account_resolution_v1"
EMAIL_NAME_ID_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
UNSPECIFIED_NAME_ID_FORMAT = "urn:oasis:names:tc:SAML:1.0:nameid-format:unspecified"
TRANSIENT_NAME_ID_FORMAT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
PERSISTENT_NAME_ID_FORMAT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
UNSPECIFIED_ATTRIBUTE_NAME_FORMAT = (
    "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"
)


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _dedupe(values: list[str | None]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        cleaned = _clean(value)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def _template_value(value: Any) -> str | None:
    if isinstance(value, dict):
        return _clean(value.get("template"))
    return _clean(getattr(value, "template", None))


def saml_provider_id(app_id: str) -> str:
    return f"okta:saml:provider:{app_id}"


def saml_issuer_id(app_id: str) -> str:
    return f"okta:saml:issuer:{app_id}"


def saml_acs_id(app_id: str, index: int = 0) -> str:
    return f"okta:saml:acs:{app_id}:{index}"


def saml_claim_mapping_id(app_id: str, index: int = 0) -> str:
    return f"okta:saml:claim-mapping:{app_id}:{index}"


def saml_service_provider_id(idp_id: str) -> str:
    return f"okta:saml:service-provider:{idp_id}"


def saml_trusted_issuer_id(entity_id: str, tenant_domain: str) -> str:
    """Return the collection-local key used to join an IdP to its issuer row."""
    if not isinstance(tenant_domain, str) or not tenant_domain.strip():
        raise ValueError("tenant_domain is required for trusted issuer identity")
    identity = json.dumps(
        [tenant_domain.strip().casefold(), entity_id],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return f"okta:saml:trusted-issuer:{hashlib.sha256(identity.encode('ascii')).hexdigest()}"


def saml_sp_acs_id(idp_id: str, index: int = 0) -> str:
    return f"okta:saml:sp-acs:{idp_id}:{index}"


def saml_account_resolution_rule_id(idp_id: str) -> str:
    return f"okta:saml:account-resolution-rule:{idp_id}"


def saml_account_resolution_field_id(idp_id: str) -> str:
    return f"okta:saml:account-resolution-field:{idp_id}:login"


def _sign_on(application) -> Any:
    settings = getattr(application, "settings", None)
    return getattr(settings, "sign_on", None)


def _app_settings(application) -> dict[str, Any]:
    settings = getattr(application, "settings", None)
    app_settings = getattr(settings, "app", None)
    return app_settings if isinstance(app_settings, dict) else {}


def _concrete_issuer(value: Any) -> str | None:
    issuer = _clean(value)
    return issuer if issuer and "${" not in issuer else None


def _idp_issuer_resolution(application, sign_on: Any) -> tuple[str | None, list[str]]:
    metadata_issuer = _concrete_issuer(
        getattr(application, "saml_metadata_entity_id", None)
    )
    configured_value = _clean(getattr(sign_on, "idp_issuer", None))
    configured_issuer = _concrete_issuer(configured_value)
    if metadata_issuer and configured_issuer and metadata_issuer != configured_issuer:
        return None, ["conflicting_concrete_issuer_evidence"]
    if metadata_issuer:
        diagnostics = (
            ["configured_issuer_superseded_by_metadata"]
            if configured_value and not configured_issuer
            else []
        )
        return metadata_issuer, diagnostics
    if configured_issuer:
        return configured_issuer, []
    if configured_value:
        return None, ["unresolved_idp_issuer_expression"]
    return None, ["missing_issuer_evidence"]


@dataclass(frozen=True)
class _ExplicitRouteExtraction:
    routes: tuple[SamlRouteEvidence, ...] = ()
    acs_urls: tuple[str, ...] = ()
    sp_entity_id: str | None = None
    diagnostics: tuple[str, ...] = ()
    contradictory: bool = False


def _explicit_sp_entity(sign_on: Any) -> tuple[str | None, str | None, list[str]]:
    audience_override = _clean(getattr(sign_on, "audience_override", None))
    if audience_override:
        return audience_override, "settings.signOn.audienceOverride", []

    slo = getattr(sign_on, "slo", None) or {}
    candidates = [
        (
            _clean(getattr(sign_on, "sp_issuer", None)),
            "settings.signOn.spIssuer",
        ),
        (_clean(getattr(sign_on, "audience", None)), "settings.signOn.audience"),
        (_clean(slo.get("spIssuer")), "settings.signOn.slo.spIssuer"),
    ]
    populated = [(value, source) for value, source in candidates if value]
    if len({value for value, _ in populated}) > 1:
        return None, None, ["conflicting_explicit_sp_entity_fields"]
    if populated:
        value, source = populated[0]
        return value, source, []
    return None, None, []


def _primary_explicit_acs(sign_on: Any) -> tuple[str | None, str | None]:
    candidates = [
        (
            _clean(getattr(sign_on, "sso_acs_url_override", None)),
            "settings.signOn.ssoAcsUrlOverride",
        ),
        (
            _clean(getattr(sign_on, "sso_acs_url", None)),
            "settings.signOn.ssoAcsUrl",
        ),
        (
            _clean(getattr(sign_on, "recipient_override", None)),
            "settings.signOn.recipientOverride",
        ),
        (
            _clean(getattr(sign_on, "destination_override", None)),
            "settings.signOn.destinationOverride",
        ),
        (
            _clean(getattr(sign_on, "recipient", None)),
            "settings.signOn.recipient",
        ),
        (
            _clean(getattr(sign_on, "destination", None)),
            "settings.signOn.destination",
        ),
    ]
    return next(
        ((value, source) for value, source in candidates if value), (None, None)
    )


def _explicit_acs_endpoints(sign_on: Any) -> list[tuple[Any, str]]:
    direct = [
        (endpoint, f"settings.signOn.acsEndpoints[{index}].url")
        for index, endpoint in enumerate(getattr(sign_on, "acs_endpoints", None) or [])
    ]
    assertion_encryption = getattr(sign_on, "assertion_encryption", None)
    encrypted = [
        (
            endpoint,
            f"settings.signOn.assertionEncryption.acsEndpoints[{index}].url",
        )
        for index, endpoint in enumerate(
            getattr(assertion_encryption, "acs_endpoints", None) or []
        )
    ]
    return [*direct, *encrypted]


def _explicit_saml_routes(application) -> _ExplicitRouteExtraction:
    sign_on = _sign_on(application)
    if not sign_on:
        return _ExplicitRouteExtraction()

    sp_entity_id, sp_entity_source, diagnostics = _explicit_sp_entity(sign_on)
    primary_acs_url, primary_acs_source = _primary_explicit_acs(sign_on)
    acs_candidates: list[tuple[str, str, int | None, str | None, bool | None]] = []
    if primary_acs_url and primary_acs_source:
        acs_candidates.append((primary_acs_url, primary_acs_source, 0, None, True))
    for endpoint, source_field in _explicit_acs_endpoints(sign_on):
        acs_url = _clean(getattr(endpoint, "url", None))
        if acs_url:
            acs_candidates.append(
                (
                    acs_url,
                    source_field,
                    getattr(endpoint, "index", None),
                    _clean(getattr(endpoint, "binding", None)),
                    getattr(endpoint, "is_default", None),
                )
            )

    acs_urls = tuple(dict.fromkeys(item[0] for item in acs_candidates))
    if diagnostics:
        return _ExplicitRouteExtraction(
            acs_urls=acs_urls,
            diagnostics=tuple(diagnostics),
            contradictory=True,
        )
    if not sp_entity_id or not sp_entity_source or not acs_candidates:
        return _ExplicitRouteExtraction(
            acs_urls=acs_urls,
            sp_entity_id=sp_entity_id,
        )

    routes: list[SamlRouteEvidence] = []
    route_keys: set[tuple[str, str, int | None, str | None, bool | None]] = set()
    for acs_url, acs_source, index, binding, is_default in acs_candidates:
        route_key = (acs_url, sp_entity_id, index, binding, is_default)
        if route_key in route_keys:
            continue
        route_keys.add(route_key)
        routes.append(
            SamlRouteEvidence(
                acs_url=acs_url,
                sp_entity_id=sp_entity_id,
                index=index,
                binding=binding,
                is_default=is_default,
                target_product_family="generic_saml",
                route_source="settings.signOn",
                extraction_mode="explicit_generic",
                acs_source_field=acs_source,
                sp_entity_source_field=sp_entity_source,
            )
        )
    return _ExplicitRouteExtraction(
        routes=tuple(routes),
        acs_urls=acs_urls,
        sp_entity_id=sp_entity_id,
    )


def _saml_routes(
    application,
) -> tuple[list[SamlRouteEvidence], list[str]]:
    if not is_saml_application(application):
        return [], []

    explicit = _explicit_saml_routes(application)
    oin_resolution = resolve_oin_routes(
        getattr(application, "name", None),
        _app_settings(application),
    )
    oin_routes = list(oin_resolution.routes)
    if explicit.contradictory:
        return [], list(explicit.diagnostics)

    if explicit.routes:
        diagnostics = list(explicit.diagnostics)
        explicit_keys = {
            (route.acs_url, route.sp_entity_id) for route in explicit.routes
        }
        oin_keys = {(route.acs_url, route.sp_entity_id) for route in oin_routes}
        if oin_keys - explicit_keys:
            conflict = "explicit_generic_route_overrides_conflicting_oin_route"
            diagnostics.append(conflict)
            return [
                replace(
                    route,
                    route_conflicts=(*route.route_conflicts, conflict),
                )
                for route in explicit.routes
            ], diagnostics
        return list(explicit.routes), diagnostics

    if oin_routes:
        partial_diagnostics = []
        if explicit.acs_urls:
            partial_diagnostics.append(
                "partial_explicit_acs_conflicts_with_oin_route"
                if any(route.acs_url not in explicit.acs_urls for route in oin_routes)
                else "missing_authoritative_sp_entity_evidence"
            )
        if explicit.sp_entity_id:
            partial_diagnostics.append(
                "partial_explicit_sp_entity_conflicts_with_oin_route"
                if any(
                    explicit.sp_entity_id != route.sp_entity_id for route in oin_routes
                )
                else "missing_authoritative_acs_evidence"
            )
        if partial_diagnostics:
            return [], partial_diagnostics
        return oin_routes, list(oin_resolution.diagnostics)

    if oin_resolution.diagnostics:
        return [], list(oin_resolution.diagnostics)
    if explicit.acs_urls and not explicit.sp_entity_id:
        return [], ["missing_authoritative_sp_entity_evidence"]
    if explicit.sp_entity_id and not explicit.acs_urls:
        return [], ["missing_authoritative_acs_evidence"]
    return [], ["missing_authoritative_acs_and_sp_entity_evidence"]


def _field_value(source: Any, field_name: str) -> str | None:
    return _clean(getattr(source, field_name, None))


def _profile_value(profile: Any, field_name: str) -> str | None:
    return _field_value(profile, field_name) if profile else None


def _template_field(template: str | None) -> str | None:
    value = _clean(template)
    if not value:
        return None
    if value.startswith("${") and value.endswith("}"):
        value = value[2:-1].strip()
    return value


def _application_user_value(template: str | None, application_user: Any) -> str | None:
    field = _template_field(template)
    credentials = getattr(application_user, "credentials", None)
    profile = getattr(application_user, "profile", None)
    username = _field_value(credentials, "username") if credentials else None

    if not field:
        return username
    if field in {"appuser.userName", "source.login", "user.login"}:
        return username or _profile_value(profile, "login")
    if field in {"source.email", "user.email"}:
        return _profile_value(profile, "email")
    if field in {"source.firstName", "user.firstName"}:
        return _profile_value(profile, "first_name")
    if field in {"source.lastName", "user.lastName"}:
        return _profile_value(profile, "last_name")
    return None


_DIRECT_PROFILE_EXPRESSION = re.compile(
    r"^(source|user|appuser)\.([A-Za-z_][A-Za-z0-9_]*)$"
)
_V0_4_PROJECTION_PROPERTIES = {
    "source.login": "login",
    "user.login": "login",
    "source.email": "email",
    "user.email": "email",
    "source.firstName": "first_name",
    "user.firstName": "first_name",
    "source.lastName": "last_name",
    "user.lastName": "last_name",
    "source.department": "department",
    "user.department": "department",
    "source.city": "city",
    "user.city": "city",
    "source.state": "state",
    "user.state": "state",
    "source.countryCode": "country_code",
    "user.countryCode": "country_code",
    "source.organization": "organization",
    "user.organization": "organization",
    "source.title": "title",
    "user.title": "title",
    "source.userType": "user_type",
    "user.userType": "user_type",
    "source.employeeNumber": "employee_number",
    "user.employeeNumber": "employee_number",
    "source.division": "division",
    "user.division": "division",
    "source.managerId": "manager_id",
    "user.managerId": "manager_id",
}
_V0_4_EMAIL_NAME_ID_SOURCES = frozenset(
    {"source.login", "user.login", "source.email", "user.email"}
)
_EMAIL_CLAIM_NAMES = {
    "email",
    "mail",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
}
_UPN_CLAIM_NAMES = {
    "upn",
    "userprincipalname",
    "http://schemas.xmlsoap.org/claims/upn",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
}
_ENTRA_OBJECT_ID_CLAIM_NAMES = {
    "http://schemas.microsoft.com/identity/claims/objectidentifier",
}
_COMMON_ASSERTION_FIELDS = (
    "email_match_values",
    "upn_match_values",
    "entra_object_id_match_values",
    "scoped_exact_match_values",
)
_MISSING = object()


def _mapping_get(mapping: Any, name: str, default: Any = None) -> Any:
    if isinstance(mapping, dict):
        return mapping.get(name, default)
    return getattr(mapping, name, default)


def _direct_profile_field(expression: Any) -> tuple[str, str] | None:
    value = _clean(expression)
    if not value:
        return None
    if value.startswith("${") and value.endswith("}"):
        value = value[2:-1].strip()
    match = _DIRECT_PROFILE_EXPRESSION.fullmatch(value)
    if not match:
        return None
    return match.group(1), match.group(2)


def saml_claim_projection(
    *,
    source_property: str | None,
    expression: str | None,
    claim_type: str,
    name_id_format: str | None,
) -> dict[str, str | bool] | None:
    """Return an exact v0.4 native-property projection, if one is approved.

    The producer intentionally accepts only direct source/user expressions that
    match the source property already emitted on the normalized claim mapping.
    Transforms, appuser values, and ambiguous source declarations retain v0.3
    behavior and produce no v0.4 projection declaration.
    """

    direct_field = _direct_profile_field(expression)
    if direct_field is None:
        return None
    source = f"{direct_field[0]}.{direct_field[1]}"
    property_name = _V0_4_PROJECTION_PROPERTIES.get(source)
    if source != source_property or property_name is None:
        return None

    if (
        claim_type == "name_id"
        and name_id_format == EMAIL_NAME_ID_FORMAT
        and source in _V0_4_EMAIL_NAME_ID_SOURCES
    ):
        predicate = "email_address_nameid"
        output = "email_match_values"
        normalizer = "email_v1"
    else:
        predicate = "direct_untransformed"
        output = "match_values"
        normalizer = "source_exact_v1"

    return {
        "principal_value_projection_profile": "openhound_okta_principal_property_v1",
        "principal_value_source_type": "native_principal_property",
        "projection_source": source,
        "principal_node_property": property_name,
        "projection_predicate": predicate,
        "projected_match_value_field": output,
        "projection_normalization_profile": normalizer,
        "projection_scope": "provider_mapping",
        "projection_complete": True,
    }


def _profile_dict(profile: Any) -> dict[str, Any] | None:
    if profile is None:
        return None
    if isinstance(profile, dict):
        return profile
    model_dump = getattr(profile, "model_dump", None)
    if callable(model_dump):
        return model_dump(by_alias=True)
    return None


def _profile_field(profile: Any, field_name: str) -> Any:
    values = _profile_dict(profile)
    if values is None:
        return _MISSING
    if field_name in values:
        return values[field_name]
    casefolded = {
        key.casefold(): value for key, value in values.items() if isinstance(key, str)
    }
    return casefolded.get(field_name.casefold(), _MISSING)


def _source_exact_values(value: Any) -> list[str]:
    if value is _MISSING or value is None or isinstance(value, dict):
        return []
    candidates = value if isinstance(value, (list, tuple, set)) else [value]
    result: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        if candidate is None or isinstance(candidate, (dict, list, tuple, set)):
            continue
        source_exact = candidate if isinstance(candidate, str) else str(candidate)
        if not source_exact.strip() or source_exact in seen:
            continue
        seen.add(source_exact)
        result.append(source_exact)
    return result


def _dedupe_exact(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def _application_user_direct_values(
    direct_field: tuple[str, str],
    application_user: Any,
    source_profile: Any = _MISSING,
) -> list[str]:
    namespace, field_name = direct_field
    profile = getattr(application_user, "profile", None)
    credentials = getattr(application_user, "credentials", None)

    if namespace == "appuser":
        if field_name.casefold() == "username":
            value = getattr(credentials, "username", _MISSING)
        else:
            value = _profile_field(profile, field_name)
        return _source_exact_values(value)

    if source_profile is not _MISSING:
        return _source_exact_values(_profile_field(source_profile, field_name))

    # Legacy collections did not expose the source-user lookup. Preserve their
    # resolved application username for the common source.login template.
    if field_name.casefold() == "login" and credentials is not None:
        username = getattr(credentials, "username", _MISSING)
        values = _source_exact_values(username)
        if values:
            return values
    return _source_exact_values(_profile_field(profile, field_name))


def _source_login_email_values(
    direct_field: tuple[str, str] | None,
    values: list[str],
    source_profile: Any,
) -> list[str]:
    if (
        source_profile is _MISSING
        or direct_field is None
        or direct_field[0] != "source"
        or direct_field[1].casefold() != "login"
    ):
        return []

    result: list[str] = []
    for value in values:
        if any(
            ord(character) < 32 or 127 <= ord(character) <= 159 for character in value
        ):
            continue
        trimmed = value.strip()
        if any(character.isspace() for character in trimmed):
            continue
        if trimmed.count("@") != 1 or not all(trimmed.split("@", 1)):
            continue
        result.append(trimmed.casefold())
    return result


def _claim_family(mapping: Any, direct_field: tuple[str, str] | None) -> str:
    claim_type = _clean(_mapping_get(mapping, "claim_type"))
    if claim_type == "name_id":
        name_id_format = _clean(
            _mapping_get(mapping, "format") or _mapping_get(mapping, "name_id_format")
        )
        if name_id_format == TRANSIENT_NAME_ID_FORMAT:
            return "transient"
        if name_id_format == EMAIL_NAME_ID_FORMAT:
            return "email_match_values"
        if name_id_format == PERSISTENT_NAME_ID_FORMAT:
            return "scoped_exact_match_values"
        if _mapping_get(mapping, "mapping_origin") == "application_user_name":
            return "scoped_exact_match_values"
        if direct_field:
            field_name = direct_field[1].casefold()
            if field_name in {"email", "mail"}:
                return "email_match_values"
            if field_name in {"upn", "userprincipalname"}:
                return "upn_match_values"
        return "raw_name_id"

    claim_name = (_clean(_mapping_get(mapping, "claim_name")) or "").casefold()
    if claim_name in _EMAIL_CLAIM_NAMES:
        return "email_match_values"
    if claim_name in _UPN_CLAIM_NAMES:
        return "upn_match_values"
    if claim_name in _ENTRA_OBJECT_ID_CLAIM_NAMES:
        return "entra_object_id_match_values"
    return "exceptional"


def _canonical_common_value(family: str, source_exact: str) -> str | None:
    value = source_exact.strip()
    if family in {"email_match_values", "upn_match_values"}:
        return value.casefold()
    if family == "entra_object_id_match_values":
        try:
            return str(UUID(value))
        except ValueError:
            return None
    if family == "scoped_exact_match_values":
        return value
    return None


def _fallback_application_claim_mapping(application_user: Any) -> dict[str, Any]:
    subject_template = getattr(application_user, "app_subject_name_id_template", None)
    user_name_template = getattr(application_user, "app_user_name_template", None)
    return {
        "id": saml_claim_mapping_id(getattr(application_user, "app_id"), 0),
        "claim_name": "NameID",
        "mapping_type": "name_id",
        "mapping_origin": (
            "subject_name_id" if subject_template else "application_user_name"
        ),
        "claim_type": "name_id",
        "source_property": saml_match_source(
            subject_template or user_name_template or "appuser.userName"
        ),
        "expression": subject_template or user_name_template or "appuser.userName",
        "format": _clean(getattr(application_user, "app_subject_name_id_format", None))
        or UNSPECIFIED_NAME_ID_FORMAT,
    }


def saml_application_assertion_evidence(
    application_user: Any,
    claim_mappings: list[Any] | tuple[Any, ...] | None = None,
    source_profile: Any = _MISSING,
    group_membership: MembershipCheck | None = None,
    aws_sources: AwsRoleSources | None = None,
) -> dict[str, Any]:
    """Resolve every source-proven outbound assertion value for one assignment.

    ``group_membership`` answers whether this user is in a group, for attribute
    expressions that test group membership. ``aws_sources`` carries the group
    data for the roles of an AWS Account Federation application.
    """

    mappings = (
        [_fallback_application_claim_mapping(application_user)]
        if claim_mappings is None
        else list(claim_mappings)
    )
    evidence: dict[str, Any] = {
        "match_values": [],
        "email_match_values": [],
        "upn_match_values": [],
        "entra_object_id_match_values": [],
        "scoped_exact_match_values": [],
        "incomplete_match_value_fields": [],
        "source_properties": [],
        "claim_values": [],
    }

    # A SAML application always has a NameID mapping. An explicitly empty
    # preprocessed mapping set therefore means the authoritative configuration
    # was unavailable, not that the application asserts no identity values.
    if claim_mappings is not None and not mappings:
        evidence["incomplete_match_value_fields"] = list(_COMMON_ASSERTION_FIELDS)
        return evidence

    incomplete_fields: set[str] = set()
    aws_custom_ids: dict[str, str] = {}  # mapping ID to claim name
    # The native Role value is the same for every mapping, so it is made once.
    native_role = cache(
        partial(_aws_role_value, application_user, aws_sources),
    )
    for mapping in mappings:
        origin = _mapping_get(mapping, "mapping_origin")
        if origin in {ROLE_ORIGIN, ROLE_SESSION_NAME_ORIGIN}:
            if mapping_id := _clean(_mapping_get(mapping, "id")):
                evidence["claim_values"].append(
                    _aws_claim_value(mapping_id, origin, native_role)
                )
            continue
        if (
            application_user.app_name == AppName.AWS_ACCOUNT_FEDERATION
            and origin == "attribute_statement"
            and _mapping_get(mapping, "claim_name")
            in {ROLE_ATTRIBUTE, ROLE_SESSION_NAME_ATTRIBUTE}
        ):
            if custom_id := _clean(_mapping_get(mapping, "id")):
                aws_custom_ids[custom_id] = _mapping_get(mapping, "claim_name")
        expression = _mapping_get(mapping, "expression")
        direct_field = _direct_profile_field(expression)
        declared_source = _mapping_get(mapping, "source_property")
        declared_direct = (
            _direct_profile_field(declared_source) if declared_source else direct_field
        )
        source_conflict = bool(
            direct_field and declared_source and declared_direct != direct_field
        )
        resolvable = direct_field is not None and not source_conflict
        values = (
            _application_user_direct_values(
                direct_field, application_user, source_profile
            )
            if resolvable and direct_field
            else []
        )
        family = _claim_family(mapping, direct_field)
        source_login_email_values = (
            _source_login_email_values(
                direct_field,
                values,
                source_profile,
            )
            if resolvable
            and _clean(_mapping_get(mapping, "claim_type")) == "name_id"
            and family != "transient"
            else []
        )
        mapping_id = _clean(_mapping_get(mapping, "id"))
        source_property = (
            f"{direct_field[0]}.{direct_field[1]}" if direct_field else None
        )

        if family in _COMMON_ASSERTION_FIELDS:
            canonical_values = [
                canonical
                for value in values
                if (canonical := _canonical_common_value(family, value)) is not None
            ]
            if not resolvable or len(canonical_values) != len(values) or not values:
                incomplete_fields.add(family)
            evidence["match_values"].extend(values)
            evidence[family].extend(canonical_values)
            evidence["email_match_values"].extend(source_login_email_values)
            if values and source_property:
                evidence["source_properties"].append(source_property)
            continue

        if family == "raw_name_id" and values:
            evidence["match_values"].extend(values)
            evidence["email_match_values"].extend(source_login_email_values)
            if source_property:
                evidence["source_properties"].append(source_property)
            continue

        if not mapping_id:
            continue
        # A constant is the same value for every eligible user, so it needs no
        # membership proof and is complete.
        fixed_value = parse_fixed_value(expression) if family == "exceptional" else None
        if fixed_value is not None:
            evidence["claim_values"].append(
                {
                    "mapping_id": mapping_id,
                    "match_values": [fixed_value],
                    "canonical_match_values": [fixed_value],
                    "unsafe_match_values": [],
                    "incomplete": False,
                    "source_property": None,
                }
            )
            continue
        group_tests = parse_group_tests(expression) if family == "exceptional" else None
        if group_tests is not None:
            group_result = evaluate_group_tests(group_tests, group_membership)
            group_values = group_result.values if group_result is not None else []
            # AWS rejects the response when a false string clause sends an
            # empty AttributeValue. Keep the other pairs as raw evidence only:
            # canonical values can prove a match even on an incomplete claim.
            has_empty_aws_role_value = (
                group_result is not None
                and group_result.has_failed_test
                and group_tests.form == "string"
                and _mapping_get(mapping, "claim_name") == ROLE_ATTRIBUTE
                and application_user.app_name != AppName.AWS_ACCOUNT_FEDERATION
            )
            evidence["claim_values"].append(
                {
                    "mapping_id": mapping_id,
                    "match_values": group_values,
                    "canonical_match_values": (
                        [] if has_empty_aws_role_value else group_values
                    ),
                    "unsafe_match_values": (
                        group_values if has_empty_aws_role_value else []
                    ),
                    "incomplete": group_result is None or has_empty_aws_role_value,
                    "incomplete_reason": (
                        "okta_null_clause_gives_empty_value"
                        if has_empty_aws_role_value
                        else None
                    ),
                    "source_property": None,
                }
            )
            continue
        exceptional = {
            "mapping_id": mapping_id,
            "match_values": values,
            "canonical_match_values": ([] if family == "transient" else list(values)),
            "unsafe_match_values": list(values) if family == "transient" else [],
            "incomplete": not resolvable or not values,
            "source_property": source_property,
        }
        evidence["claim_values"].append(exceptional)

    for claim_value in evidence["claim_values"]:
        claim_name = aws_custom_ids.get(claim_value["mapping_id"])
        if claim_name == ROLE_ATTRIBUTE:
            _mark_role_source_conflict(claim_value, native_role())
        elif claim_name == ROLE_SESSION_NAME_ATTRIBUTE:
            # Item 6: Okta does not document the source for this application.
            claim_value["incomplete"] = True
            claim_value["incomplete_reason"] = (
                IncompleteReason.ROLE_SESSION_NAME_SOURCE_UNPROVEN.value
            )

    evidence["match_values"] = _dedupe_exact(evidence["match_values"])
    for field_name in _COMMON_ASSERTION_FIELDS:
        evidence[field_name] = _dedupe_exact(evidence[field_name])
    evidence["source_properties"] = _dedupe_exact(evidence["source_properties"])
    evidence["incomplete_match_value_fields"] = [
        field_name
        for field_name in _COMMON_ASSERTION_FIELDS
        if field_name in incomplete_fields
    ]
    return evidence


def _aws_role_value(
    application_user: Any, aws_sources: AwsRoleSources | None
) -> RoleValue:
    """Native `Role` values of an AWS Account Federation assignment."""

    sources = aws_sources or AwsRoleSources(
        AwsFederationSettings.from_app_settings(
            getattr(application_user, "app_settings", None)
        ),
        UNREADABLE_GROUPS,
    )
    return role_value(
        _profile_dict(getattr(application_user, "profile", None)), sources
    )


def _aws_claim_value(
    mapping_id: str, origin: str, native_role: Callable[[], RoleValue]
) -> dict[str, Any]:
    """Claim value for a mapping that the producer adds for the AWS application."""

    if origin == ROLE_SESSION_NAME_ORIGIN:
        # The source of this value is not documented (record, item 6).
        values: tuple[str, ...] = ()
        reason: IncompleteReason | None = (
            IncompleteReason.ROLE_SESSION_NAME_SOURCE_UNPROVEN
        )
    else:
        native = native_role()
        values, reason = native.match_values, native.reason
    return {
        "mapping_id": mapping_id,
        "match_values": list(values),
        "canonical_match_values": list(values),
        "unsafe_match_values": [],
        "incomplete": reason is not None,
        "incomplete_reason": reason.value if reason else None,
        "source_property": None,
    }


def _mark_role_source_conflict(claim_value: dict[str, Any], native: RoleValue) -> None:
    """Add the native roles to a custom `Role` statement and mark the value incomplete.

    Design rule 1: the custom statement and the application settings can
    disagree, and Okta does not document which one wins.
    """

    values = list(dict.fromkeys([*claim_value["match_values"], *native.match_values]))
    claim_value["match_values"] = values
    claim_value["canonical_match_values"] = list(values)
    claim_value["incomplete"] = True
    claim_value["incomplete_reason"] = IncompleteReason.ROLE_SOURCE_CONFLICT.value


def _idp_user_value(template: str | None, idp_user: Any) -> str | None:
    field = _template_field(template)
    profile = getattr(idp_user, "profile", None)

    if not field:
        return None
    if field == "idpuser.email":
        return _profile_value(profile, "email")
    if field == "idpuser.subjectNameId":
        return _profile_value(profile, "subject_name_id")
    if field == "idpuser.subjectNameQualifier":
        return _profile_value(profile, "subject_name_qualifier")
    if field == "idpuser.subjectNameId + '@' + idpuser.subjectNameQualifier":
        subject = _profile_value(profile, "subject_name_id")
        qualifier = _profile_value(profile, "subject_name_qualifier")
        if subject and qualifier:
            return f"{subject}@{qualifier}"
    return None


def saml_application_match_values(application_user: Any) -> list[str]:
    return saml_application_identity_evidence(application_user)["match_values"]


def saml_application_identity_evidence(
    application_user: Any,
) -> dict[str, list[str]]:
    """Resolve the legacy selected NameID view for API compatibility."""

    evidence = saml_application_assertion_evidence(application_user)
    return {
        "match_values": evidence["match_values"],
        "email_match_values": evidence["email_match_values"],
        "scoped_exact_match_values": evidence["scoped_exact_match_values"],
    }


def saml_idp_user_match_values(idp_user: Any) -> list[str]:
    return saml_idp_user_identity_evidence(idp_user)["match_values"]


def saml_idp_user_identity_evidence(idp_user: Any) -> dict[str, list[str]]:
    """Preserve values from Okta's native resolved inbound-IdP user link."""

    template = getattr(idp_user, "idp_subject_user_name_template", None)
    subject_value = _idp_user_value(template, idp_user)
    external_id = _clean(getattr(idp_user, "external_id", None))
    profile = getattr(idp_user, "profile", None)
    ms_object_identifier = _profile_value(profile, "ms_object_identifier")
    match_values = _dedupe([subject_value, external_id, ms_object_identifier])
    source_property = saml_match_source(template)

    email_values = (
        [subject_value.casefold()]
        if subject_value and source_property == "idpuser.email"
        else []
    )
    entra_object_ids: list[str] = []
    idp_url = _clean(getattr(idp_user, "idp_url", None))
    if (
        ms_object_identifier
        and idp_url
        and EntraTenantIdResolver.is_microsoft_login_url(idp_url)
    ):
        try:
            entra_object_ids.append(str(UUID(ms_object_identifier)))
        except ValueError:
            pass

    classified = {*email_values, *entra_object_ids}
    scoped_exact_values = [
        value
        for value in match_values
        if value.casefold() not in {item.casefold() for item in classified}
    ]
    return {
        "match_values": match_values,
        "email_match_values": email_values,
        "entra_object_id_match_values": entra_object_ids,
        "scoped_exact_match_values": scoped_exact_values,
    }


def saml_match_source(template: str | None) -> str | None:
    return _template_field(template)


def _statement_source_property(expression: str | None) -> str | None:
    """Return a readable source field only when Okta supplied an expression."""

    value = _clean(expression)
    if not value or value.startswith(("{", "[")):
        return None
    return saml_match_source(value)


def _statement_value(statement: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = statement.get(key)
        if isinstance(value, list):
            cleaned_values = _dedupe([str(item) for item in value])
            if cleaned_values:
                return ",".join(cleaned_values)
        cleaned_value = _clean(value)
        if cleaned_value:
            return cleaned_value
    return None


def _statement_expression(statement: dict[str, Any]) -> str | None:
    value = _statement_value(
        statement,
        "value",
        "expression",
        "filterValue",
        "values",
        "attributeValue",
    )
    if value:
        return value
    if statement:
        return json.dumps(statement, sort_keys=True, separators=(",", ":"))
    return None


def is_saml_application(application) -> bool:
    return getattr(application, "sign_on_mode", None) == "SAML_2_0"


def is_saml_identity_provider(identity_provider) -> bool:
    protocol = getattr(identity_provider, "protocol", None)
    return (
        getattr(identity_provider, "type", None) == "SAML2"
        and getattr(protocol, "type", None) == "SAML2"
    )


def normalize_okta_account_state(status: Any) -> str:
    """Map authoritative Okta lifecycle status to the v0.3 vocabulary."""

    native_status = _clean(status)
    if native_status is None:
        return "unknown"
    return {
        "ACTIVE": "enabled",
        "SUSPENDED": "suspended",
        "DEPROVISIONED": "deprovisioned",
        "LOCKED_OUT": "login_blocked",
    }.get(native_status, "unknown")


@dataclass(frozen=True)
class _AccountResolutionEvidence:
    assertion_field: str | None = None
    expression: str | None = None
    summary: str | None = None
    diagnostics: tuple[str, ...] = ()


def _empty_policy_filter(value: Any) -> bool:
    return value is None or value == "" or value == {} or value == []


class _InboundPolicyDiagnostic(StrEnum):
    """Fixed diagnostic codes safe to report from saved policy evidence."""

    MISSING_POLICY = "missing_identity_provider_policy"
    MISSING_ACCOUNT_LINK = "missing_policy.accountLink"
    MISSING_SUBJECT = "missing_policy.subject"
    ACCOUNT_LINK_ACTION = "policy.accountLink.action_must_be_AUTO"
    ACCOUNT_LINK_FILTER = "policy.accountLink.filter_is_scoped_or_unsupported"
    MATCH_TYPE = "policy.subject.matchType_must_be_USERNAME"
    SUBJECT_FILTER = "policy.subject.filter_is_unsupported"
    MATCH_ATTRIBUTE = "policy.subject.matchAttribute_conflicts_with_username"
    TRANSFORMED_USERNAME = "transformed_username_matching_is_unsupported"
    USERNAME_TEMPLATE = "policy.subject.userNameTemplate_is_unsupported"


_INBOUND_POLICY_DIAGNOSTICS = frozenset(code.value for code in _InboundPolicyDiagnostic)


def _account_resolution_evidence(identity_provider) -> _AccountResolutionEvidence:
    """Fail closed unless Okta fully proves automatic exact login matching."""

    if not is_saml_identity_provider(identity_provider):
        return _AccountResolutionEvidence()

    policy = getattr(identity_provider, "policy", None)
    if policy is None:
        return _AccountResolutionEvidence(
            diagnostics=(_InboundPolicyDiagnostic.MISSING_POLICY.value,)
        )

    account_link = getattr(policy, "account_link", None)
    subject = getattr(policy, "subject", None)
    diagnostics: list[str] = []
    if not isinstance(account_link, dict):
        diagnostics.append(_InboundPolicyDiagnostic.MISSING_ACCOUNT_LINK.value)
        account_link = {}
    if not isinstance(subject, dict):
        diagnostics.append(_InboundPolicyDiagnostic.MISSING_SUBJECT.value)
        subject = {}

    if _clean(account_link.get("action")) != "AUTO":
        diagnostics.append(_InboundPolicyDiagnostic.ACCOUNT_LINK_ACTION.value)
    if not _empty_policy_filter(account_link.get("filter")):
        diagnostics.append(_InboundPolicyDiagnostic.ACCOUNT_LINK_FILTER.value)

    if _clean(subject.get("matchType")) != "USERNAME":
        diagnostics.append(_InboundPolicyDiagnostic.MATCH_TYPE.value)
    if not _empty_policy_filter(subject.get("filter")):
        diagnostics.append(_InboundPolicyDiagnostic.SUBJECT_FILTER.value)
    if not _empty_policy_filter(subject.get("matchAttribute")):
        diagnostics.append(_InboundPolicyDiagnostic.MATCH_ATTRIBUTE.value)
    if getattr(policy, "transformed_username_matching_enabled", None) is True:
        diagnostics.append(_InboundPolicyDiagnostic.TRANSFORMED_USERNAME.value)

    user_name_template = subject.get("userNameTemplate")
    template = (
        _clean(user_name_template.get("template"))
        if isinstance(user_name_template, dict)
        else None
    )
    assertion_field = (
        {
            "idpuser.email": "email_match_values",
            "idpuser.subjectNameId": "scoped_exact_match_values",
            "saml.subjectNameId": "scoped_exact_match_values",
        }.get(template)
        if template is not None
        else None
    )
    if assertion_field is None:
        diagnostics.append(_InboundPolicyDiagnostic.USERNAME_TEMPLATE.value)

    if diagnostics:
        return _AccountResolutionEvidence(diagnostics=tuple(diagnostics))

    assert assertion_field is not None
    assertion_label = {
        "email_match_values": "email value",
        "scoped_exact_match_values": "route-scoped exact value",
    }[assertion_field]
    return _AccountResolutionEvidence(
        assertion_field=assertion_field,
        expression=(
            'account.fields.exists(field, field.name == "login" && '
            f"assertion.{assertion_field}.exists(value, value in "
            "field.match_values))"
        ),
        summary=f'Any assertion {assertion_label} exactly matches account field "login"',
    )


def _idp_trust(identity_provider) -> Any:
    protocol = getattr(identity_provider, "protocol", None)
    credentials = getattr(protocol, "credentials", None)
    return getattr(credentials, "trust", None)


def _raw_trusted_issuer(identity_provider) -> str | None:
    issuer = getattr(_idp_trust(identity_provider), "issuer", None)
    return issuer if issuer is not None and issuer != "" else None


def _trusted_audience(identity_provider) -> str | None:
    return _clean(getattr(_idp_trust(identity_provider), "audience", None))


def _idp_sp_entity_id(identity_provider) -> str | None:
    return _clean(
        getattr(identity_provider, "saml_metadata_entity_id", None)
    ) or _trusted_audience(identity_provider)


def _idp_acs_url(identity_provider) -> str | None:
    links = getattr(identity_provider, "links", None) or {}
    acs = links.get("acs") if isinstance(links, dict) else None
    if isinstance(acs, dict):
        return _clean(acs.get("href"))
    return _clean(getattr(acs, "href", None))


def _idp_acs_endpoint(identity_provider) -> Any:
    protocol = getattr(identity_provider, "protocol", None)
    endpoints = getattr(protocol, "endpoints", None)
    return getattr(endpoints, "acs", None)


def _okta_org_trust_specific_acs_url(
    identity_provider,
    metadata_urls: set[str],
) -> str | None:
    """Derive Okta's exact trust route from a source-proven shared ACS."""

    if getattr(identity_provider, "status", None) != "ACTIVE":
        return None

    acs_endpoint = _idp_acs_endpoint(identity_provider)
    if _clean(getattr(acs_endpoint, "type", None)) != "ORG":
        return None

    shared_url = _idp_acs_url(identity_provider)
    if not shared_url:
        return None
    if metadata_urls and shared_url not in metadata_urls:
        return None

    parsed = urlsplit(shared_url)
    if (
        parsed.scheme.casefold() != "https"
        or not parsed.netloc
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != "/sso/saml2"
        or parsed.query
        or parsed.fragment
    ):
        return None

    idp_id = _clean(getattr(identity_provider, "id", None))
    if not idp_id or quote(idp_id, safe="") != idp_id:
        return None

    return urlunsplit(
        (
            parsed.scheme,
            parsed.netloc,
            f"{parsed.path}/{idp_id}",
            "",
            "",
        )
    )


def saml_federation_provider_row(application) -> dict[str, Any] | None:
    sign_on = _sign_on(application)
    if not is_saml_application(application):
        return None
    idp_issuer, issuer_resolution_diagnostics = _idp_issuer_resolution(
        application, sign_on
    )
    routes, route_diagnostics = _saml_routes(application)
    acs_rows = _saml_acs_rows(application, routes)
    claim_mapping_rows = saml_claim_mapping_rows(application)
    return {
        "id": saml_provider_id(application.id),
        "app_id": application.id,
        "app_name": application.name,
        "app_label": application.label,
        "app_status": application.status,
        "issuer_id": saml_issuer_id(application.id) if idp_issuer else None,
        "acs_ids": [row["id"] for row in acs_rows],
        "claim_mapping_ids": [row["id"] for row in claim_mapping_rows],
        "enabled": application.status == "ACTIVE",
        "issuer_resolution_diagnostics": issuer_resolution_diagnostics,
        "route_diagnostics": route_diagnostics,
    }


def saml_claim_mapping_rows(application) -> list[dict[str, Any]]:
    sign_on = _sign_on(application)
    if not is_saml_application(application) or not sign_on:
        return []

    rows: list[dict[str, Any]] = []
    subject_template = _clean(getattr(sign_on, "subject_name_id_template", None))
    credentials = getattr(application, "credentials", None)
    user_name_template = _template_value(
        getattr(credentials, "user_name_template", None)
    )

    if subject_template or user_name_template:
        native_format = _clean(getattr(sign_on, "subject_name_id_format", None))
        rows.append(
            {
                "id": saml_claim_mapping_id(application.id, len(rows)),
                "app_id": application.id,
                "app_name": application.name,
                "app_label": application.label,
                "claim_name": "NameID",
                "mapping_type": "name_id",
                "mapping_origin": (
                    "subject_name_id" if subject_template else "application_user_name"
                ),
                "claim_type": "name_id",
                "source_property": saml_match_source(
                    subject_template or user_name_template
                ),
                "expression": subject_template or user_name_template,
                "name_id_format": native_format,
                "format": native_format or UNSPECIFIED_NAME_ID_FORMAT,
                "format_was_omitted": native_format is None,
                "name_format": None,
                "name_format_was_omitted": None,
            }
        )

    statements = [
        ("attribute", item)
        for item in getattr(sign_on, "attribute_statements", None) or []
    ]
    statements.extend(
        [
            ("configured_attribute", item)
            for item in getattr(sign_on, "configured_attribute_statements", None) or []
        ]
    )
    for mapping_type, statement in statements:
        if not isinstance(statement, dict):
            continue
        expression = _statement_expression(statement)
        claim_name = _statement_value(statement, "name", "attributeName", "type")
        if not expression and not claim_name:
            continue
        # Okta's native statement names the NameFormat `namespace`.
        native_name_format = _statement_value(
            statement,
            "nameFormat",
            "name_format",
            "namespace",
        )
        rows.append(
            {
                "id": saml_claim_mapping_id(application.id, len(rows)),
                "app_id": application.id,
                "app_name": application.name,
                "app_label": application.label,
                "claim_name": claim_name or "attribute",
                "mapping_type": mapping_type,
                "mapping_origin": "attribute_statement",
                "claim_type": "attribute",
                "source_property": _statement_source_property(expression),
                "expression": expression,
                "name_id_format": None,
                "format": None,
                "format_was_omitted": None,
                "name_format": (
                    native_name_format or UNSPECIFIED_ATTRIBUTE_NAME_FORMAT
                ),
                "name_format_was_omitted": native_name_format is None,
            }
        )

    rows.extend(_aws_account_federation_mapping_rows(application, rows))
    return rows


def _aws_account_federation_mapping_rows(
    application, rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Claim mappings that Okta's AWS Account Federation application sends natively.

    The application sends `Role` and `RoleSessionName` without an attribute
    statement. A custom statement for the same attribute already has a row and
    is not repeated (a custom `Role` statement is a source conflict). Okta does
    not document the NameFormat, so it is the default, marked as omitted.
    """

    if application.name != AppName.AWS_ACCOUNT_FEDERATION:
        return []
    existing = {row["claim_name"] for row in rows}
    native = (
        (ROLE_ATTRIBUTE, ROLE_ORIGIN),
        (ROLE_SESSION_NAME_ATTRIBUTE, ROLE_SESSION_NAME_ORIGIN),
    )
    return [
        {
            "id": saml_claim_mapping_id(application.id, len(rows) + index),
            "app_id": application.id,
            "app_name": application.name,
            "app_label": application.label,
            "claim_name": claim_name,
            "mapping_type": "attribute",
            "mapping_origin": origin,
            "claim_type": "attribute",
            "source_property": None,
            "expression": None,
            "name_id_format": None,
            "format": None,
            "format_was_omitted": None,
            "name_format": UNSPECIFIED_ATTRIBUTE_NAME_FORMAT,
            "name_format_was_omitted": True,
        }
        for index, (claim_name, origin) in enumerate(
            item for item in native if item[0] not in existing
        )
    ]


def saml_issuer_row(application) -> dict[str, Any] | None:
    sign_on = _sign_on(application)
    if not is_saml_application(application):
        return None
    entity_id, _ = _idp_issuer_resolution(application, sign_on)
    if not entity_id:
        return None
    return {
        "id": saml_issuer_id(application.id),
        "app_id": application.id,
        "app_name": application.name,
        "app_label": application.label,
        "source_object_kind": nk.APPLICATION,
        "entity_id": entity_id,
    }


def saml_acs_rows(application) -> list[dict[str, Any]]:
    routes, _ = _saml_routes(application)
    return _saml_acs_rows(application, routes)


def _saml_acs_rows(
    application,
    routes: list[SamlRouteEvidence],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    used_id_indexes: set[int] = set()
    for route in routes:
        preferred_id_index = route.index if route.index is not None else len(rows)
        id_index = int(preferred_id_index)
        while id_index in used_id_indexes:
            id_index += 1
        used_id_indexes.add(id_index)
        row = {
            "id": saml_acs_id(application.id, id_index),
            "app_id": application.id,
            "app_name": application.name,
            "app_label": application.label,
            "source_object_kind": nk.APPLICATION,
            "acs_url": route.acs_url,
            "sp_entity_id": route.sp_entity_id,
            "index": route.index if route.index is not None else id_index,
            "binding": route.binding,
            "is_default": route.is_default,
            "source_technology": "okta",
            "provider_family": "okta",
            "target_product_family": route.target_product_family,
            "route_source": route.route_source,
            "extraction_mode": route.extraction_mode,
            "acs_source_field": route.acs_source_field,
            "sp_entity_source_field": route.sp_entity_source_field,
            "route_conflicts": list(route.route_conflicts),
        }
        rows.append(row)

    return rows


def saml_service_provider_row(
    identity_provider,
    tenant_domain: str,
) -> dict[str, Any] | None:
    if not is_saml_identity_provider(identity_provider):
        return None

    issuer = _raw_trusted_issuer(identity_provider)
    acs_rows = saml_sp_acs_rows(identity_provider)
    resolution = _account_resolution_evidence(identity_provider)
    rule_id = (
        saml_account_resolution_rule_id(identity_provider.id)
        if resolution.expression
        else None
    )
    return {
        "id": saml_service_provider_id(identity_provider.id),
        "idp_id": identity_provider.id,
        "idp_name": identity_provider.name,
        "idp_type": identity_provider.type,
        "idp_status": identity_provider.status,
        "sp_entity_id": _idp_sp_entity_id(identity_provider),
        "issuer_id": (
            saml_trusted_issuer_id(issuer, tenant_domain)
            if issuer is not None
            else None
        ),
        "acs_ids": [row["id"] for row in acs_rows],
        "account_resolution_rule_id": rule_id,
        "account_resolution_field_id": (
            saml_account_resolution_field_id(identity_provider.id) if rule_id else None
        ),
        "account_resolution_diagnostics": list(resolution.diagnostics),
        "enabled": identity_provider.status == "ACTIVE",
    }


def saml_account_resolution_rule_row(
    identity_provider,
) -> dict[str, Any] | None:
    resolution = _account_resolution_evidence(identity_provider)
    if not resolution.expression or not resolution.summary:
        return None
    return {
        "id": saml_account_resolution_rule_id(identity_provider.id),
        "idp_id": identity_provider.id,
        "idp_name": identity_provider.name,
        "field_id": saml_account_resolution_field_id(identity_provider.id),
        "expression_language": "cel",
        "expression_profile": ACCOUNT_RESOLUTION_PROFILE,
        "expression": resolution.expression,
        "summary": resolution.summary,
    }


def saml_account_resolution_field_row(
    identity_provider,
) -> dict[str, Any] | None:
    resolution = _account_resolution_evidence(identity_provider)
    if not resolution.expression:
        return None
    return {
        "id": saml_account_resolution_field_id(identity_provider.id),
        "idp_id": identity_provider.id,
        "idp_name": identity_provider.name,
        "account_field_name": "login",
    }


def saml_trusted_issuer_row(
    identity_provider,
    tenant_domain: str,
) -> dict[str, Any] | None:
    if not is_saml_identity_provider(identity_provider):
        return None
    entity_id = _raw_trusted_issuer(identity_provider)
    if entity_id is None:
        return None
    return {
        "id": saml_trusted_issuer_id(entity_id, tenant_domain),
        "entity_id": entity_id,
    }


def saml_sp_acs_rows(identity_provider) -> list[dict[str, Any]]:
    if not is_saml_identity_provider(identity_provider):
        return []

    sp_entity_id = _idp_sp_entity_id(identity_provider)
    if not sp_entity_id:
        return []

    metadata_routes = []
    seen_urls: set[str] = set()
    for endpoint in (
        getattr(identity_provider, "saml_metadata_acs_endpoints", None) or []
    ):
        acs_url = _clean(getattr(endpoint, "url", None))
        if not acs_url or acs_url in seen_urls:
            continue
        seen_urls.add(acs_url)
        metadata_routes.append(
            {
                "acs_url": acs_url,
                "index": getattr(endpoint, "index", None),
                "binding": _clean(getattr(endpoint, "binding", None)),
                "is_default": getattr(endpoint, "is_default", None),
            }
        )

    if metadata_routes:
        rows = [
            {
                "id": saml_sp_acs_id(identity_provider.id, row_index),
                "app_id": identity_provider.id,
                "app_name": identity_provider.name,
                "app_label": identity_provider.name,
                "source_object_kind": nk.IDP,
                "acs_url": route["acs_url"],
                "sp_entity_id": sp_entity_id,
                "index": (route["index"] if route["index"] is not None else row_index),
                "binding": route["binding"],
                "is_default": route["is_default"],
                "route_source": "identity_provider_metadata",
                "extraction_mode": "explicit_metadata",
                "acs_source_field": (
                    "metadata.SPSSODescriptor.AssertionConsumerService.Location"
                ),
                "sp_entity_source_field": "metadata.EntityDescriptor.entityID",
            }
            for row_index, route in enumerate(metadata_routes)
        ]
    else:
        acs_url = _idp_acs_url(identity_provider)
        if not acs_url:
            return []
        seen_urls.add(acs_url)
        rows = [
            {
                "id": saml_sp_acs_id(identity_provider.id, 0),
                "app_id": identity_provider.id,
                "app_name": identity_provider.name,
                "app_label": identity_provider.name,
                "source_object_kind": nk.IDP,
                "acs_url": acs_url,
                "sp_entity_id": sp_entity_id,
                "index": 0,
                "binding": _clean(
                    getattr(_idp_acs_endpoint(identity_provider), "binding", None)
                ),
                "is_default": True,
            }
        ]

    trust_specific_url = _okta_org_trust_specific_acs_url(
        identity_provider,
        seen_urls,
    )
    if not trust_specific_url or trust_specific_url in seen_urls:
        return rows

    used_indexes = {row["index"] for row in rows if isinstance(row.get("index"), int)}
    alias_index = max(used_indexes, default=-1) + 1
    rows.append(
        {
            "id": saml_sp_acs_id(identity_provider.id, len(rows)),
            "app_id": identity_provider.id,
            "app_name": identity_provider.name,
            "app_label": identity_provider.name,
            "source_object_kind": nk.IDP,
            "acs_url": trust_specific_url,
            "sp_entity_id": sp_entity_id,
            "index": alias_index,
            "binding": _clean(
                getattr(_idp_acs_endpoint(identity_provider), "binding", None)
            ),
            "is_default": False,
            "target_product_family": "okta_inbound_saml",
            "route_source": ("identity_provider_api+documented_okta_trust_route"),
            "extraction_mode": "allowlisted_deterministic_route",
            "acs_source_field": (
                "_links.acs.href+protocol.endpoints.acs.type+identity_provider.id"
            ),
            "sp_entity_source_field": (
                "metadata.EntityDescriptor.entityID"
                if _clean(getattr(identity_provider, "saml_metadata_entity_id", None))
                else "protocol.credentials.trust.audience"
            ),
        }
    )
    return rows


def saml_match_values(*values: str | None) -> list[str]:
    return _dedupe(list(values))


@dataclass
class SamlFederationProviderProperties(OktaNodeProperties):
    """Properties for a normalized Okta SAML federation provider.

    Attributes:
        app_id: The Okta application ID that implements the provider.
        app_name: The Okta application internal name.
        app_label: The Okta application display label.
        app_status: The Okta application lifecycle status.
        enabled: Whether the application is active.
        issuer_resolution_diagnostics: Missing or conflicting issuer evidence retained for review.
        route_diagnostics: Missing or conflicting route evidence retained for review.
        schema_contract_version: Fact-local normalized SAML contract version.
    """

    app_id: str
    app_name: str
    app_label: str
    app_status: str
    enabled: bool
    issuer_resolution_diagnostics: list[str] = dc_field(default_factory=list)
    route_diagnostics: list[str] = dc_field(default_factory=list)
    schema_contract_version: str = SAML_CONTRACT_VERSION


@dataclass
class SamlIssuerProperties(OktaNodeProperties):
    """Properties for a normalized Okta SAML issuer.

    Attributes:
        app_id: The Okta application ID that owns the issuer.
        app_name: The Okta application internal name.
        app_label: The Okta application display label.
        source_object_kind: The native OpenGraph kind that owns this SAML issuer.
        entity_id: The byte-exact SAML issuer entity ID.
        schema_contract_version: Fact-local normalized SAML contract version.
    """

    app_id: str
    app_name: str
    app_label: str
    entity_id: str
    source_object_kind: str = nk.APPLICATION
    schema_contract_version: str = SAML_CONTRACT_VERSION


@dataclass
class SamlAssertionConsumerServiceProperties(OktaNodeProperties):
    """Properties for a normalized Okta-targeted SAML ACS route.

    Attributes:
        app_id: The Okta application ID that owns the ACS route.
        app_name: The Okta application internal name.
        app_label: The Okta application display label.
        source_object_kind: The native OpenGraph kind that owns this ACS route.
        acs_url: The byte-exact SAML assertion consumer service URL.
        sp_entity_id: The byte-exact SAML service provider entity ID.
        index: The ACS endpoint index from Okta.
        binding: The SAML binding for this ACS endpoint, when present.
        is_default: Whether Okta marks this ACS endpoint as default.
        source_technology: The native technology that produced the route evidence.
        provider_family: The SAML identity-provider technology family.
        target_product_family: The allowlisted downstream product family.
        route_source: The native settings source used for the route tuple.
        extraction_mode: Whether the route was explicit or deterministically derived.
        acs_source_field: The exact native field that proved or scoped the ACS URL.
        sp_entity_source_field: The exact native field that proved or scoped the SP entity.
        route_conflicts: Conflicting lower-precedence route evidence retained for review.
        schema_contract_version: Fact-local normalized SAML contract version.
    """

    app_id: str
    app_name: str
    app_label: str
    acs_url: str
    sp_entity_id: str
    index: int
    source_object_kind: str = nk.APPLICATION
    binding: str | None = None
    is_default: bool | None = None
    source_technology: str = "okta"
    provider_family: str = "okta"
    target_product_family: str = "generic_saml"
    route_source: str = "settings.signOn"
    extraction_mode: str = "explicit_generic"
    acs_source_field: str | None = None
    sp_entity_source_field: str | None = None
    route_conflicts: list[str] = dc_field(default_factory=list)
    schema_contract_version: str = SAML_CONTRACT_VERSION


@dataclass
class SamlClaimMappingProperties(OktaNodeProperties):
    """Properties for a normalized Okta SAML claim mapping.

    Attributes:
        app_id: The Okta application ID that owns the claim mapping.
        app_name: The Okta application internal name.
        app_label: The Okta application display label.
        claim_name: The SAML claim or NameID slot being populated.
        mapping_type: The Okta mapping source, such as name_id or attribute.
        mapping_origin: The native configuration slot that supplied the mapping.
        source_property: The portable source field name when it can be resolved.
        expression: The raw Okta expression or statement payload.
        name_id_format: The requested SAML NameID format when the mapping is NameID.
        claim_type: Contract claim type, either name_id or attribute.
        format: Effective NameID format for a name_id mapping.
        format_was_omitted: Whether the native NameID format was omitted.
        name_format: Effective attribute NameFormat for an attribute mapping.
        name_format_was_omitted: Whether the native attribute NameFormat was omitted.
        principal_value_projection_profile: Registered v0.4 native-property projection profile.
        principal_value_source_type: Contract source family for an approved projection.
        projection_source: Exact native Okta expression source being projected.
        principal_node_property: Emitted Okta_User property containing the value.
        projection_predicate: Registered mapping predicate for the projection.
        projected_match_value_field: SAML value family populated by the projection.
        projection_normalization_profile: Registered normalizer for the value family.
        projection_scope: Contract scope that binds the projection to this mapping.
        projection_complete: Whether this mapping has an exact approved projection.
        schema_contract_version: Fact-local normalized SAML contract version.
    """

    app_id: str
    app_name: str
    app_label: str
    claim_name: str
    mapping_type: str
    claim_type: str
    mapping_origin: str | None = None
    source_property: str | None = None
    expression: str | None = None
    name_id_format: str | None = None
    format: str | None = None
    format_was_omitted: bool | None = None
    name_format: str | None = None
    name_format_was_omitted: bool | None = None
    principal_value_projection_profile: str | None = None
    principal_value_source_type: str | None = None
    projection_source: str | None = None
    principal_node_property: str | None = None
    projection_predicate: str | None = None
    projected_match_value_field: str | None = None
    projection_normalization_profile: str | None = None
    projection_scope: str | None = None
    projection_complete: bool | None = None
    schema_contract_version: str = SAML_CONTRACT_VERSION


@dataclass
class SamlRelationshipProperties(EdgeProperties):
    """Fact-local metadata for normalized Okta SAML topology.

    Attributes:
        schema_contract_version: Fact-local normalized SAML contract version.
    """

    schema_contract_version: str = SAML_CONTRACT_VERSION


@dataclass
class SamlMatchValuesEdgeProperties(EdgeProperties):
    """Properties for normalized Okta SAML match-value edges.

    Attributes:
        match_values: Identity values Okta can assert for the assignment.
        source_property: The Okta field or expression source for the match values.
        email_match_values: Canonical email values justified by native semantics.
        scoped_exact_match_values: Route-scoped exact NameID or provider-subject values.
        schema_contract_version: Fact-local normalized SAML contract version.
    """

    match_values: list[str] = dc_field(default_factory=list)
    source_property: str | None = None
    source_properties: list[str] = dc_field(default_factory=list)
    email_match_values: list[str] = dc_field(default_factory=list)
    upn_match_values: list[str] = dc_field(default_factory=list)
    entra_object_id_match_values: list[str] = dc_field(default_factory=list)
    scoped_exact_match_values: list[str] = dc_field(default_factory=list)
    incomplete_match_value_fields: list[str] = dc_field(default_factory=list)
    assignment_source: str | None = None
    schema_contract_version: str = SAML_CONTRACT_VERSION


@dataclass
class SamlPrincipalSetEligibilityEdgeProperties(EdgeProperties):
    """Non-traversable v0.4 evidence for a native Okta group assignment.

    Attributes:
        schema_contract_version: Fact-local SAML contract version.
        eligibility_subject_type: Declares that this fact starts at a principal set.
        eligibility_expansion_profile: Immutable profile governing native membership.
        eligibility_identity_mode: Contract identity algorithm used for all keys.
        eligibility_source_id: Stable source-scoped Okta collection identifier.
        eligibility_authority_id: Stable Okta authority scope.
        canonical_policy_identity: Canonical selector and positive operand identity.
        canonical_branch_identity: Canonical branch identity for the positive selector.
        eligibility_policy_key: Contract-derived policy UUIDv5 key.
        eligibility_branch_key: Contract-derived branch UUIDv5 key.
        eligibility_partition_key: Contract-derived partition UUIDv5 key.
        eligibility_evidence_key: Contract-derived operand UUIDv5 key.
        eligibility_basis: Native source of the eligibility decision.
        selector_operator: Registered positive selector operator.
        operand_role: Registered policy operand role.
        policy_evaluability: Current static evaluation capability.
        policy_branch_count: Number of branches represented by this policy.
        branch_positive_operand_count: Number of positive operands in this branch.
        membership_coverage: Completeness of the membership evidence.
        principal_reachability_coverage: Completeness of lifecycle state evidence.
        principal_exclusion_coverage: Completeness of principal-specific exceptions.
        policy_evaluation_coverage: Completeness of policy evaluation evidence.
        claim_evidence_coverage: Completeness of claim evidence.

    The relationship-context fields (`relationship_context_version` through
    `native_evidence_refs`) come from `saml_group_eligibility_relationship_context`.
    """

    schema_contract_version: str
    eligibility_subject_type: str
    eligibility_expansion_profile: str
    eligibility_identity_mode: str
    eligibility_source_id: str
    eligibility_authority_id: str
    canonical_policy_identity: str
    canonical_branch_identity: str
    eligibility_policy_key: str
    eligibility_branch_key: str
    eligibility_partition_key: str
    eligibility_evidence_key: str
    eligibility_basis: str
    selector_operator: str
    operand_role: str
    policy_evaluability: str
    policy_branch_count: int
    branch_positive_operand_count: int
    membership_coverage: str
    principal_reachability_coverage: str
    principal_exclusion_coverage: str
    policy_evaluation_coverage: str
    claim_evidence_coverage: str
    relationship_context_version: str
    name: str
    displayname: str
    description: str
    summary: str
    relationship_kind: str
    relationship_category: str
    source_role: str
    target_role: str
    source_technology: str
    target_technology: str
    derived: bool
    producer_extension: str
    producer_source_kind: str
    native_relationship_kind: str
    native_object_id: str
    source_environmentid: str
    target_environmentid: str
    native_evidence_refs: list[str]


@dataclass
class SamlResolutionValueEdgeProperties(EdgeProperties):
    """Source and canonical values for an exceptional account field."""

    match_values: list[str] = dc_field(default_factory=list)
    canonical_match_values: list[str] = dc_field(default_factory=list)
    unsafe_match_values: list[str] = dc_field(default_factory=list)
    source_property: str | None = None
    incomplete: bool = False
    incomplete_reason: str | None = None
    schema_contract_version: str = SAML_CONTRACT_VERSION


@app.asset(
    node=NodeDef(
        icon="id-badge",
        kind=nk.SAML_FEDERATION_PROVIDER,
        description="Normalized SAML federation provider implemented by an Okta SAML app",
        properties=SamlFederationProviderProperties,
    ),
    edges=[
        EdgeDef(
            start=nk.APPLICATION,
            end=nk.SAML_FEDERATION_PROVIDER,
            kind=ek.SAML_IMPLEMENTS,
            description="Okta application implements a normalized SAML provider",
            traversable=False,
        ),
        EdgeDef(
            start=nk.SAML_FEDERATION_PROVIDER,
            end=nk.SAML_ISSUER,
            kind=ek.SAML_ISSUES_AS,
            description="SAML provider issues assertions as an issuer entity ID",
            traversable=False,
        ),
        EdgeDef(
            start=nk.SAML_FEDERATION_PROVIDER,
            end=nk.SAML_ASSERTION_CONSUMER_SERVICE,
            kind=ek.SAML_ISSUES_ASSERTIONS_TO,
            description="SAML provider issues assertions to an SP ACS route",
            traversable=False,
        ),
        EdgeDef(
            start=nk.SAML_FEDERATION_PROVIDER,
            end=nk.SAML_CLAIM_MAPPING,
            kind=ek.SAML_HAS_CLAIM_MAPPING,
            description="SAML provider has a claim mapping explanation",
            traversable=False,
        ),
    ],
)
class SamlFederationProvider(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    app_id: str
    app_name: str
    app_label: str
    app_status: str
    issuer_id: str | None = None
    acs_ids: list[str] = Field(default_factory=list)
    claim_mapping_ids: list[str] = Field(default_factory=list)
    enabled: bool
    issuer_resolution_diagnostics: list[str] = Field(default_factory=list)
    route_diagnostics: list[str] = Field(default_factory=list)

    @property
    def as_node(self):
        return OktaNode(
            kinds=[nk.SAML_FEDERATION_PROVIDER],
            properties=SamlFederationProviderProperties(
                tenant=self._lookup.org_id(),
                tenant_domain=self._extras["tenant"],
                id=self.id,
                name=self.app_name,
                displayname=self.app_label or self.app_name,
                environmentid=self._lookup.org_id(),
                app_id=self.app_id,
                app_name=self.app_name,
                app_label=self.app_label,
                app_status=self.app_status,
                enabled=self.enabled,
                issuer_resolution_diagnostics=self.issuer_resolution_diagnostics,
                route_diagnostics=self.route_diagnostics,
                schema_contract_version=SAML_CONTRACT_VERSION,
            ),
        )

    @property
    def edges(self):
        yield Edge(
            kind=ek.SAML_IMPLEMENTS,
            start=OktaOwnedEdgePath(value=self.app_id, match_by="id"),
            end=OktaOwnedEdgePath(value=self.id, match_by="id"),
            properties=SamlRelationshipProperties(traversable=False),
        )
        if self.issuer_id:
            yield Edge(
                kind=ek.SAML_ISSUES_AS,
                start=OktaOwnedEdgePath(value=self.id, match_by="id"),
                end=OktaOwnedEdgePath(value=self.issuer_id, match_by="id"),
                properties=SamlRelationshipProperties(traversable=False),
            )
        for acs_id in self.acs_ids:
            yield Edge(
                kind=ek.SAML_ISSUES_ASSERTIONS_TO,
                start=OktaOwnedEdgePath(value=self.id, match_by="id"),
                end=OktaOwnedEdgePath(value=acs_id, match_by="id"),
                properties=SamlRelationshipProperties(traversable=False),
            )
        for claim_mapping_id in self.claim_mapping_ids:
            yield Edge(
                kind=ek.SAML_HAS_CLAIM_MAPPING,
                start=OktaOwnedEdgePath(value=self.id, match_by="id"),
                end=OktaOwnedEdgePath(value=claim_mapping_id, match_by="id"),
                properties=SamlRelationshipProperties(traversable=False),
            )


@app.asset(
    node=NodeDef(
        icon="list",
        kind=nk.SAML_CLAIM_MAPPING,
        description="Normalized SAML claim mapping for an Okta SAML app",
        properties=SamlClaimMappingProperties,
    ),
)
class SamlClaimMapping(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    @model_validator(mode="before")
    @classmethod
    def hydrate_legacy_claim_type(cls, value):
        """Keep v0.2 collections convertible after the v0.3 schema upgrade."""
        if not isinstance(value, dict) or value.get("claim_type"):
            return value
        mapping_type = value.get("mapping_type")
        if not mapping_type:
            return value
        hydrated = dict(value)
        hydrated["claim_type"] = "name_id" if mapping_type == "name_id" else "attribute"
        return hydrated

    id: str
    app_id: str
    app_name: str
    app_label: str
    claim_name: str
    mapping_type: str
    claim_type: str
    mapping_origin: str | None = None
    source_property: str | None = None
    expression: str | None = None
    name_id_format: str | None = None
    format: str | None = None
    format_was_omitted: bool | None = None
    name_format: str | None = None
    name_format_was_omitted: bool | None = None

    @property
    def as_node(self):
        shadow_mode = (
            getattr(self, "_extras", {}).get("saml_group_eligibility_mode")
            == SAML_GROUP_ELIGIBILITY_MODE_SHADOW
        )
        projection = (
            saml_claim_projection(
                source_property=self.source_property,
                expression=self.expression,
                claim_type=self.claim_type,
                name_id_format=self.format,
            )
            if shadow_mode
            else None
        )
        return OktaNode(
            kinds=[nk.SAML_CLAIM_MAPPING],
            properties=SamlClaimMappingProperties(
                tenant=self._lookup.org_id(),
                tenant_domain=self._extras["tenant"],
                id=self.id,
                name=self.claim_name,
                displayname=f"{self.app_label}:{self.claim_name}",
                environmentid=self._lookup.org_id(),
                app_id=self.app_id,
                app_name=self.app_name,
                app_label=self.app_label,
                claim_name=self.claim_name,
                mapping_type=self.mapping_type,
                claim_type=self.claim_type,
                mapping_origin=self.mapping_origin,
                source_property=self.source_property,
                expression=self.expression,
                name_id_format=self.name_id_format,
                format=self.format,
                format_was_omitted=self.format_was_omitted,
                name_format=self.name_format,
                name_format_was_omitted=self.name_format_was_omitted,
                **(projection or {}),
                schema_contract_version=(
                    SAML_V0_4_CONTRACT_VERSION if projection else SAML_CONTRACT_VERSION
                ),
            ),
        )

    @property
    def edges(self):
        return iter(())


@app.asset(
    node=NodeDef(
        icon="stamp",
        kind=nk.SAML_ISSUER,
        description="Normalized SAML issuer entity ID for an Okta SAML app",
        properties=SamlIssuerProperties,
    ),
)
class SamlIssuer(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    app_id: str
    app_name: str
    app_label: str
    entity_id: str
    source_object_kind: str = nk.APPLICATION

    @property
    def as_node(self):
        return OktaNode(
            kinds=[nk.SAML_ISSUER],
            properties=SamlIssuerProperties(
                tenant=self._lookup.org_id(),
                tenant_domain=self._extras["tenant"],
                id=self.id,
                name=self.entity_id,
                displayname=self.entity_id,
                environmentid=self._lookup.org_id(),
                app_id=self.app_id,
                app_name=self.app_name,
                app_label=self.app_label,
                entity_id=self.entity_id,
                source_object_kind=self.source_object_kind,
                schema_contract_version=SAML_CONTRACT_VERSION,
            ),
        )

    @property
    def edges(self):
        return iter(())


@app.asset(
    node=NODE_DEFS[NodeKind.ISSUER],
)
class SamlTrustedIssuer(BaseAsset):
    """Distinct conversion asset for inbound trusted issuers.

    OpenHound derives output filenames from the asset class name. Keeping inbound
    and outbound issuer streams on the same class causes the later stream to
    overwrite the earlier ``samlissuer`` graph file during conversion.
    """

    model_config = ConfigDict(populate_by_name=True)

    id: str
    entity_id: str

    @property
    def as_node(self):
        if not self.entity_id.strip():
            return None
        return issuer_node(
            INBOUND_PRODUCER,
            inbound_environment_id(cast(OktaLookup, self._lookup)),
            IssuerFact(entity_id=self.entity_id),
        )

    @property
    def edges(self):
        return iter(())


@app.asset(
    node=NodeDef(
        icon="right-to-bracket",
        kind=nk.SAML_ASSERTION_CONSUMER_SERVICE,
        description="Normalized SAML ACS route for an Okta SAML app",
        properties=SamlAssertionConsumerServiceProperties,
    ),
)
class SamlAssertionConsumerService(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    app_id: str
    app_name: str
    app_label: str
    acs_url: str
    sp_entity_id: str
    index: int
    source_object_kind: str = nk.APPLICATION
    binding: str | None = None
    is_default: bool | None = None
    source_technology: str = "okta"
    provider_family: str = "okta"
    target_product_family: str = "generic_saml"
    route_source: str = "settings.signOn"
    extraction_mode: str = "explicit_generic"
    acs_source_field: str | None = None
    sp_entity_source_field: str | None = None
    route_conflicts: list[str] = Field(default_factory=list)

    @property
    def as_node(self):
        return OktaNode(
            kinds=[nk.SAML_ASSERTION_CONSUMER_SERVICE],
            properties=SamlAssertionConsumerServiceProperties(
                tenant=self._lookup.org_id(),
                tenant_domain=self._extras["tenant"],
                id=self.id,
                name=self.acs_url,
                displayname=self.acs_url,
                environmentid=self._lookup.org_id(),
                app_id=self.app_id,
                app_name=self.app_name,
                app_label=self.app_label,
                acs_url=self.acs_url,
                sp_entity_id=self.sp_entity_id,
                index=self.index,
                source_object_kind=self.source_object_kind,
                binding=self.binding,
                is_default=self.is_default,
                source_technology=self.source_technology,
                provider_family=self.provider_family,
                target_product_family=self.target_product_family,
                route_source=self.route_source,
                extraction_mode=self.extraction_mode,
                acs_source_field=self.acs_source_field,
                sp_entity_source_field=self.sp_entity_source_field,
                route_conflicts=self.route_conflicts,
                schema_contract_version=SAML_CONTRACT_VERSION,
            ),
        )

    @property
    def edges(self):
        return iter(())


@app.asset(
    node=NODE_DEFS[NodeKind.ASSERTION_CONSUMER_SERVICE],
)
class SamlServiceProviderAssertionConsumerService(SamlAssertionConsumerService):
    """Distinct conversion asset for inbound service-provider ACS routes."""

    @property
    def as_node(self):
        """Emit a shared ACS node only when both endpoint values are present."""
        if not self.acs_url.strip() or not self.sp_entity_id.strip():
            return None
        return acs_node(
            INBOUND_PRODUCER,
            inbound_environment_id(self._lookup),
            RouteFact(acs_url=self.acs_url, sp_entity_id=self.sp_entity_id),
        )


class InboundOrganizationLookup(Protocol):
    """Organization identity needed by every inbound SAML fact."""

    def org_id(self) -> str | None: ...


def inbound_environment_id(lookup: InboundOrganizationLookup) -> str:
    """Use the same graph identity as the emitted Okta organization node."""
    org_id = lookup.org_id()
    if not isinstance(org_id, str) or not org_id:
        raise ValueError("Okta organization ID is required for inbound SAML facts")
    return org_id.upper()


def inbound_rule(assertion_field: str | None) -> AccountResolutionRuleFact | None:
    """Build the one exact-login rule proven by the native Okta policy."""
    if assertion_field is None:
        return None
    return AccountResolutionRuleFact(
        conditions=(
            AccountResolutionCondition(
                template=ConditionTemplate.COMMON_TO_ACCOUNT_FIELD,
                assertion_field=assertion_field,
                account_name="login",
            ),
        ),
    )


def inbound_assertion_field(expression: str | None) -> str | None:
    """Map only the exact source-proven rules emitted by this collector."""
    if expression is None:
        return None
    for field in ("email_match_values", "scoped_exact_match_values"):
        rule = inbound_rule(field)
        assert rule is not None
        if render_rule(rule.conditions).expression == expression:
            return field
    return None


def inbound_provider_fact(
    environment_id: str,
    idp_id: str,
    idp_name: str,
    enabled: bool | None,
    *,
    entity_id: str | None = None,
    assertion_field: str | None = None,
    idp_type: str | None = None,
    idp_status: str | None = None,
    diagnostics: tuple[str, ...] = (),
) -> ServiceProviderFact:
    """Describe an Okta IdP's SP with the same identity at every edge."""
    rule = inbound_rule(assertion_field)
    extras: dict[str, str | list[str] | None] = {
        "okta_idp_type": idp_type,
        "okta_idp_status": idp_status,
    }
    if diagnostics:
        extras["okta_account_resolution_diagnostics"] = list(diagnostics)
    return ServiceProviderFact(
        environment_id=environment_id,
        native_key=idp_id,
        native_kind=nk.IDP,
        native_object_id=idp_id,
        name=idp_name,
        enabled=enabled,
        entity_id=entity_id,
        rules=(rule,) if rule else (),
        extras=extras,
    )


def log_inbound_warning(
    lookup: OktaLookup, kind: str, native_id: str, effect: str
) -> None:
    """Log and count one inbound problem without recording assertion values."""
    logger.warning("Inbound SAML %s for %s: %s", kind, native_id, effect)
    counts = getattr(lookup, "inbound_warning_counts", None)
    if counts is not None:
        counts[kind] += 1


def log_inbound_warnings(
    warnings: list[BuildWarning], lookup: OktaLookup, idp_id: str
) -> None:
    """Report producer warnings using native IDs and fixed, value-free text."""
    effects = {
        "account_state_unknown": "account state is unknown; the account edge is retained",
        "match_values_repeated": "repeated evidence values were omitted",
        "rule_field_has_no_account_values": "account field values were omitted",
    }
    for warning in warnings:
        # The producer labels account warnings with the account endpoint ID.
        # The field name is fixed by this collector and is not an assertion value.
        account_id = warning.node_or_edge.partition("->")[2].partition(" field ")[0]
        log_inbound_warning(
            lookup,
            str(warning.code),
            account_id or idp_id,
            effects.get(str(warning.code), "the producer reported an issue"),
        )


class SamlInboundRoute(BaseModel):
    """Collected route fields used by the producer's inbound route builder."""

    id: str
    acs_url: str
    sp_entity_id: str
    binding: str | None = None
    index: int | None = None
    is_default: bool | None = None
    route_source: str | None = None

    def as_fact(self) -> RouteFact:
        """Keep route evidence on its producer-built relationship."""
        return RouteFact(
            acs_url=self.acs_url,
            sp_entity_id=self.sp_entity_id,
            binding=self.binding,
            index=self.index,
            is_default=self.is_default,
            route_source=self.route_source,
        )


@dataclass(frozen=True)
class _InboundProviderFacts:
    """Facts whose saved rows still prove an issuer, rule, or route."""

    issuer: str | None
    assertion_field: str | None
    routes: tuple[RouteFact, ...]
    diagnostics: tuple[str, ...]
    provider: InboundSamlProvider


def _external_id_uses_scoped_values(
    link: InboundSamlLink, typed_identities: list[str]
) -> bool:
    """Tell whether any candidate was in the scoped-exact family before withholding it."""
    # Okta supplies at most one typed email and Entra object ID here. If there
    # are more raw candidates, comparing only the two bounds cannot prove all
    # of them are already classified by independent evidence.
    if link.external_value_count > 2:
        return True
    classified = {value.casefold() for value in typed_identities}
    return any(
        value.casefold() not in classified
        for candidate in (link.external_id, link.last_external_id)
        if (value := _clean(candidate))
    )


def _inbound_profile_conflicts(link: InboundSamlLink) -> dict[str, tuple[str, ...]]:
    """Describe which disagreeing native inputs withhold a typed value family."""
    source = saml_match_source(link.idp_subject_user_name_template)
    impacts: dict[str, tuple[str, ...]] = {
        "subject_template": ("email_match_values", "scoped_exact_match_values"),
        "ms_object_identifier": (
            "entra_object_id_match_values",
            "scoped_exact_match_values",
        ),
    }
    if source == "idpuser.email":
        impacts["email"] = ("email_match_values",)
    if source in {
        "idpuser.subjectNameId",
        "idpuser.subjectNameId + '@' + idpuser.subjectNameQualifier",
    }:
        impacts["subject_name_id"] = ("scoped_exact_match_values",)
    if source in {
        "idpuser.subjectNameQualifier",
        "idpuser.subjectNameId + '@' + idpuser.subjectNameQualifier",
    }:
        impacts["subject_name_qualifier"] = ("scoped_exact_match_values",)
    if link.profile.ms_object_identifier:
        impacts["idp_url"] = (
            "entra_object_id_match_values",
            "scoped_exact_match_values",
        )
    return {
        field: impacts[field] for field in link.conflicting_fields if field in impacts
    }


def _inbound_account_fact(
    row: InboundSamlAccount, include_login: bool, lookup: OktaLookup
) -> AccountFact | None:
    """Combine rule and link evidence without letting either overwrite the account edge."""
    login_conflicts = include_login and row.login_conflicts
    login_values = _dedupe([row.login]) if include_login and not login_conflicts else []
    fields = (
        (
            AccountFieldFact(
                name="login",
                match_values=login_values,
                canonical_match_values=login_values,
                incomplete=login_conflicts,
            ),
        )
        if login_values or login_conflicts
        else ()
    )
    link = row.link
    external_conflicts = link is not None and link.external_id_conflicts
    if not fields and link is None:
        return None

    omitted_fields = []
    if login_conflicts:
        omitted_fields.append("profile.login")
    if external_conflicts:
        omitted_fields.append("externalId")
    if row.status_conflicts:
        omitted_fields.append("status")
    profile_conflicts = _inbound_profile_conflicts(link) if link is not None else {}
    omitted_fields.extend(profile_conflicts)
    if omitted_fields:
        log_inbound_warning(
            lookup,
            "conflicting_account_records",
            row.id,
            f"{', '.join(omitted_fields)} evidence and direct binding were omitted",
        )

    evidence = (
        saml_idp_user_identity_evidence(
            link._replace(external_id=None) if external_conflicts else link
        )
        if link is not None
        else None
    )
    match_values = evidence["match_values"] if evidence else []
    email = evidence["email_match_values"] if evidence else []
    entra = evidence["entra_object_id_match_values"] if evidence else []
    scoped = evidence["scoped_exact_match_values"] if evidence else []
    incomplete_fields = {
        family for families in profile_conflicts.values() for family in families
    }
    if link is not None and external_conflicts:
        if _external_id_uses_scoped_values(link, [*email, *entra]):
            incomplete_fields.add("scoped_exact_match_values")
        else:
            # The native field disagrees, but these values supplied no typed
            # family of their own. Keep only the reason and any rule field proof.
            match_values, email, entra, scoped = [], [], [], []
    if incomplete_fields:
        if "email_match_values" in incomplete_fields:
            email = []
        if "entra_object_id_match_values" in incomplete_fields:
            entra = []
        if "scoped_exact_match_values" in incomplete_fields:
            scoped = []
        retained = {value.casefold() for value in [*email, *entra, *scoped]}
        match_values = [value for value in match_values if value.casefold() in retained]
    direct_binding = bool(email or entra or scoped) and not omitted_fields
    if not match_values and not fields and not omitted_fields:
        return None
    return AccountFact(
        account=OktaOwnedEdgePath(value=row.id, match_by="id"),
        match_values=(
            match_values if external_conflicts else match_values or login_values
        ),
        email_match_values=email,
        entra_object_id_match_values=entra,
        scoped_exact_match_values=scoped,
        incomplete_match_value_fields=tuple(sorted(incomplete_fields)),
        source_field=(
            saml_match_source(link.idp_subject_user_name_template)
            if link is not None
            else "profile.login"
        ),
        account_state=normalize_okta_account_state(row.status),
        direct_binding=direct_binding,
        direct_binding_source=(
            "GET /api/v1/idps/{idpId}/users" if direct_binding else None
        ),
        fields=fields,
        extras={"okta_incomplete_reason": "conflicting_account_records"}
        if omitted_fields
        else {},
    )


@app.asset(
    node=NODE_DEFS[NodeKind.SERVICE_PROVIDER],
    edges=[
        EdgeDef(
            start=nk.IDP,
            end=nk.SAML_SERVICE_PROVIDER,
            kind=ek.SAML_IMPLEMENTS,
            description="Okta identity provider implements a normalized SAML service provider",
            traversable=False,
        ),
        EdgeDef(
            start=nk.SAML_SERVICE_PROVIDER,
            end=nk.SAML_ISSUER,
            kind=ek.SAML_TRUSTS_ISSUER,
            description="SAML service provider trusts an issuer entity ID",
            traversable=False,
        ),
        EdgeDef(
            start=nk.SAML_SERVICE_PROVIDER,
            end=nk.SAML_ASSERTION_CONSUMER_SERVICE,
            kind=ek.SAML_HAS_ASSERTION_CONSUMER_SERVICE,
            description="SAML service provider owns an ACS route",
            traversable=False,
        ),
        EdgeDef(
            start=nk.SAML_SERVICE_PROVIDER,
            end=nk.SAML_ACCOUNT_RESOLUTION_RULE,
            kind=ek.SAML_HAS_ACCOUNT_RESOLUTION_RULE,
            description="SAML service provider uses an exact Okta login-resolution rule",
            traversable=False,
        ),
        EdgeDef(
            start=nk.SAML_ACCOUNT_RESOLUTION_RULE,
            end=nk.SAML_ACCOUNT_RESOLUTION_FIELD,
            kind=ek.SAML_USES_ACCOUNT_RESOLUTION_FIELD,
            description="Okta account-resolution rule reads the native login field",
            traversable=False,
        ),
        EdgeDef(
            start=nk.SAML_SERVICE_PROVIDER,
            end=nk.USER,
            kind=ek.SAML_HAS_ACCOUNT,
            description="SAML service provider can resolve assertions to an Okta account",
            traversable=False,
        ),
        EdgeDef(
            start=nk.USER,
            end=nk.SAML_ACCOUNT_RESOLUTION_FIELD,
            kind=ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE,
            description="Okta account supplies an exact login-resolution value",
            traversable=False,
        ),
    ],
)
class SamlServiceProvider(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    idp_id: str
    idp_name: str
    idp_type: str
    idp_status: str
    sp_entity_id: str | None = None
    issuer_id: str | None = None
    acs_ids: list[str] = Field(default_factory=list)
    account_resolution_rule_id: str | None = None
    account_resolution_field_id: str | None = None
    account_resolution_diagnostics: list[str] = Field(default_factory=list)
    enabled: bool

    @cached_property
    def _include_in_graph(self) -> bool:
        """Claim the native ID regardless of which saved copy triggers conversion."""
        lookup = cast(OktaLookup, self._lookup)
        return lookup.include_inbound_provider(self.idp_id)

    @cached_property
    def _fact(self) -> ServiceProviderFact:
        """Build the provider from independently verified saved facts."""
        provider = self._evidence.provider
        return inbound_provider_fact(
            inbound_environment_id(cast(OktaLookup, self._lookup)),
            self.idp_id,
            provider.name or self.idp_id,
            provider.enabled,
            entity_id=provider.entity_id,
            assertion_field=self._evidence.assertion_field,
            idp_type=provider.idp_type,
            idp_status=provider.idp_status,
            diagnostics=self._evidence.diagnostics,
        )

    @cached_property
    def _evidence(self) -> _InboundProviderFacts:
        """Resolve each provider fact and record omissions once per object."""
        lookup = cast(OktaLookup, self._lookup)
        evidence = lookup.inbound_saml_evidence(self.idp_id)
        provider = evidence.provider or InboundSamlProvider()
        logged: dict[tuple[str, str], None] = {}

        def diagnostic(code: str, native_id: str, effect: str) -> None:
            """Keep graph reason codes unique while logging each affected object."""
            key = code, native_id
            if key not in logged:
                logged[key] = None
                log_inbound_warning(lookup, code, native_id, effect)

        if evidence.row_count == 0:
            diagnostic(
                "provider_evidence_missing_row",
                self.idp_id,
                "issuer, route and rule evidence were omitted",
            )
        elif evidence.row_count > 1:
            diagnostic(
                "provider_evidence_repeated_rows",
                self.idp_id,
                "only agreed issuer, route and rule evidence was retained",
            )

        metadata_omissions = {
            "name": (
                "provider_conflicting_name",
                "the native ID was used as the display name",
            ),
            "enabled": (
                "provider_conflicting_enablement",
                "account sign-in evidence was omitted",
            ),
            "idp_type": (
                "provider_conflicting_type",
                "the Okta provider type was omitted",
            ),
            "idp_status": (
                "provider_conflicting_status",
                "the Okta provider status was omitted",
            ),
            "entity_id": (
                "provider_conflicting_entity_id",
                "the provider entity ID was omitted",
            ),
        }
        for field in provider.conflicts:
            if field == "idp_status" and "enabled" in provider.conflicts:
                continue  # One diagnostic covers the disagreement about enablement.
            code, effect = metadata_omissions[field]
            diagnostic(code, self.idp_id, effect)

        issuer = evidence.issuer
        issuer_problem = None
        if evidence.issuer_conflicts:
            issuer_problem = "issuer_omitted_conflicting_rows"
        elif provider.issuer_expected and issuer is None:
            issuer_problem = "issuer_omitted_missing_row"
        elif issuer is not None and not issuer.strip():
            issuer_problem = "issuer_omitted_blank_value"
        if issuer_problem:
            diagnostic(issuer_problem, self.idp_id, "issuer trust edge was omitted")
            issuer = None

        assertion_field = inbound_assertion_field(evidence.rule_expression)
        rule_problem = None
        if evidence.rule_conflicts:
            rule_problem = "rule_omitted_conflicting_rows"
        elif provider.rule_expected and evidence.rule_expression is None:
            rule_problem = "rule_omitted_missing_row"
        elif evidence.rule_expression is not None and assertion_field is None:
            rule_problem = "rule_omitted_unknown_expression"
        elif assertion_field is not None and not evidence.rule_field_proven:
            rule_problem = "rule_omitted_missing_field_row"
        if rule_problem:
            diagnostic(rule_problem, self.idp_id, "account resolution rule was omitted")
            assertion_field = None
        for raw in provider.diagnostics:
            code = "unknown_account_resolution_diagnostic"
            if raw in _INBOUND_POLICY_DIAGNOSTICS:
                code = (
                    re.sub(r"([a-z])([A-Z])", r"\1_\2", raw).replace(".", "_").lower()
                )
            diagnostic(
                code,
                self.idp_id,
                "account resolution rule was omitted"
                if assertion_field is None
                else "account resolution rule was retained",
            )

        wanted = provider.route_ids
        for route_id in sorted(provider.conflicting_route_ids):
            diagnostic(
                "route_omitted_conflicting_references",
                route_id,
                "ACS route edge was omitted",
            )
        present: set[str] = set()
        blank_routes: set[str] = set()
        endpoints_by_id: dict[str, str] = {}
        unique: dict[str, SamlInboundRoute] = {}
        conflicts: dict[str, str] = {}
        for raw_route in evidence.routes:
            route = SamlInboundRoute.model_validate_json(raw_route)
            if route.id not in wanted:
                continue
            present.add(route.id)
            if not route.acs_url.strip() or not route.sp_entity_id.strip():
                blank_routes.add(route.id)
                continue
            endpoint_id = shared_acs_id(route.acs_url, route.sp_entity_id)
            prior_endpoint = endpoints_by_id.setdefault(route.id, endpoint_id)
            if prior_endpoint != endpoint_id:
                conflicts[prior_endpoint] = route.id
                conflicts[endpoint_id] = route.id
            prior = unique.setdefault(endpoint_id, route)
            if prior.as_fact() != route.as_fact():
                conflicts[endpoint_id] = min(
                    prior.id, route.id, conflicts.get(endpoint_id, route.id)
                )
        for route_id in sorted(wanted - present):
            diagnostic(
                "route_omitted_missing_row", route_id, "ACS route edge was omitted"
            )
        for route_id in sorted(blank_routes):
            diagnostic(
                "route_omitted_blank_endpoint", route_id, "ACS route edge was omitted"
            )
        for route_id in conflicts.values():
            diagnostic(
                "route_omitted_conflicting_properties",
                route_id,
                "ACS route edge was omitted",
            )

        blank_endpoints = {
            endpoints_by_id[route_id]
            for route_id in blank_routes
            if route_id in endpoints_by_id
        }
        return _InboundProviderFacts(
            issuer,
            assertion_field,
            tuple(
                route.as_fact()
                for endpoint, route in unique.items()
                if endpoint not in conflicts and endpoint not in blank_endpoints
            ),
            tuple(dict.fromkeys(code for code, _ in logged)),
            provider,
        )

    @property
    def as_node(self):
        """Emit a provider even when one of its facts was omitted."""
        if not self._include_in_graph:
            return None
        return service_provider_node(INBOUND_PRODUCER, self._fact)

    @property
    def _account_resolution_edges(self) -> Iterator[Edge]:
        """Emit a single stream of merged account facts for this provider."""
        # Unknown enablement permits a conditional route in the correlator.
        # Leave independently proven route and rule facts, but give it no
        # account membership or login proof from which to derive a sign-in.
        if self._fact.enabled is None:
            return
        lookup = cast(OktaLookup, self._lookup)
        has_rule = bool(self._fact.rules)
        # rc2 builds a list of edges. Bound that list and evaluate the warning
        # for a missing rule field over the entire stream, not each batch.
        found_rule_fields = False
        rows = lookup.iter_user_saml_accounts(
            self.idp_id, include_rule_accounts=has_rule
        )
        for batch in batched(rows, 500):
            accounts = []
            fields_only: set[str] = set()
            for row in batch:
                account = _inbound_account_fact(row, has_rule, lookup)
                if account is None:
                    continue
                accounts.append(account)
                # Native membership suppresses a rule candidate even if the
                # link lacks enough evidence to emit a direct account edge.
                if (
                    row.has_native_link
                    and not account.direct_binding
                    and not account.extras
                ):
                    fields_only.add(row.id.upper())
            built_edges, warnings = service_provider_edges(
                INBOUND_PRODUCER,
                self._fact,
                native=None,
                trusted_issuer=None,
                routes=(),
                accounts=accounts,
            )
            log_inbound_warnings(
                [
                    warning
                    for warning in warnings
                    if warning.code != "rule_field_has_no_account_values"
                ],
                lookup,
                self.idp_id,
            )
            for edge in built_edges:
                if edge.kind == ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE:
                    found_rule_fields = True
                    yield edge
                elif edge.kind == ek.SAML_HAS_ACCOUNT and (
                    not isinstance(edge.end, EdgePath)
                    or edge.end.value not in fields_only
                ):
                    yield edge
        if has_rule and not found_rule_fields:
            log_inbound_warning(
                lookup,
                "rule_field_has_no_account_values",
                self.idp_id,
                "account field values were omitted",
            )

    @property
    def edges(self) -> Iterator[Edge]:
        """Emit proven provider relations and accounts."""
        if not self._include_in_graph:
            return
        issuer = self._evidence.issuer
        edges, _ = service_provider_edges(
            INBOUND_PRODUCER,
            self._fact,
            native=OktaOwnedEdgePath(value=self.idp_id, match_by="id"),
            trusted_issuer=IssuerFact(entity_id=issuer) if issuer is not None else None,
            routes=self._evidence.routes,
        )
        yield from edges
        yield from self._account_resolution_edges


@app.asset(
    node=NODE_DEFS[NodeKind.ACCOUNT_RESOLUTION_RULE],
)
class SamlAccountResolutionRule(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    idp_id: str
    idp_name: str
    field_id: str
    expression_language: str
    expression_profile: str
    expression: str
    summary: str

    @property
    def as_node(self):
        """Emit this saved rule only when the provider has the same proven rule."""
        if self._fact.rules:
            return account_resolution_rule_node(
                INBOUND_PRODUCER, self._fact, self._fact.rules[0]
            )
        return None

    @cached_property
    def _fact(self) -> ServiceProviderFact:
        """Use the same evidence as the provider rule edge."""
        lookup = cast(OktaLookup, self._lookup)
        evidence = lookup.inbound_saml_evidence(self.idp_id)
        return inbound_provider_fact(
            inbound_environment_id(lookup),
            self.idp_id,
            self.idp_name,
            True,
            assertion_field=(
                inbound_assertion_field(evidence.rule_expression)
                if evidence.rule_field_proven
                and evidence.rule_expression == self.expression
                else None
            ),
        )

    @property
    def edges(self) -> Iterator[Edge]:
        """The provider emits the field edge once from agreed rule evidence."""
        return iter(())


@app.asset(
    node=NODE_DEFS[NodeKind.ACCOUNT_RESOLUTION_FIELD],
)
class SamlAccountResolutionField(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    idp_id: str
    idp_name: str
    account_field_name: str

    @property
    def as_node(self):
        """Emit only the field read by the provider's proven rule."""
        lookup = cast(OktaLookup, self._lookup)
        evidence = lookup.inbound_saml_evidence(self.idp_id)
        if (
            self.account_field_name != "login"
            or not evidence.rule_field_proven
            or inbound_assertion_field(evidence.rule_expression) is None
        ):
            return None
        return account_resolution_field_node(
            INBOUND_PRODUCER,
            inbound_provider_fact(
                inbound_environment_id(lookup), self.idp_id, self.idp_name, True
            ),
            self.account_field_name,
        )

    @property
    def edges(self):
        return iter(())
