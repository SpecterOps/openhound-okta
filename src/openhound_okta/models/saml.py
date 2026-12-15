from collections.abc import Callable
import logging
from dataclasses import dataclass, replace
from functools import cache, partial
import hashlib
import json
import re
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import UUID

from openhound_saml_producer.account_resolution import render_rule
from openhound_saml_producer import log_omitted_fact
from openhound_saml_producer.contract import ConditionTemplate
from openhound_saml_producer.facts import (
    AccountResolutionCondition,
    AccountResolutionRuleFact,
    ClaimProjection,
)

from openhound_okta.kinds import nodes as nk
from openhound_okta.oin_routes import (
    SamlRouteEvidence,
    default_name_id_format,
    resolve_oin_routes,
)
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
    role_session_name,
    role_value,
)
from openhound_okta.saml_group_expression import (
    MembershipCheck,
    evaluate_group_tests,
    parse_fixed_value,
    parse_group_tests,
)
from openhound_okta.utils.entra_tenant import EntraTenantIdResolver


logger = logging.getLogger(__name__)

SAML_CONTRACT_VERSION = "opengraph-saml-v0.3.0"
ACCOUNT_RESOLUTION_PROFILE = "saml_account_resolution_v1"
EMAIL_NAME_ID_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
# SAML Core 2.0, section 2.2.2 (errata E60): an omitted Format is the 1.1 URI.
UNSPECIFIED_NAME_ID_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
TRANSIENT_NAME_ID_FORMAT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
PERSISTENT_NAME_ID_FORMAT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
# The format is not known: Okta's API does not return the default of an
# application type, and the OIN catalog has no entry for it
# (SpecterOps/saml-og-research#271). The value is deliberately not a SAML URI,
# so no SAML rule or reader mistakes it for a format that Okta sent.
UNKNOWN_NAME_ID_FORMAT = "unknown"
# Where the NameID Format of a claim mapping comes from.
NAME_ID_FORMAT_CONFIGURED = "okta_configured"
NAME_ID_FORMAT_OIN_CATALOG = "oin_catalog"
NAME_ID_FORMAT_UNKNOWN = UNKNOWN_NAME_ID_FORMAT
# Why an eligibility edge marks a value family incomplete. The first that applies wins.
CLAIM_MAPPINGS_UNAVAILABLE = "okta_claim_mappings_unavailable"
SOURCE_USER_UNAVAILABLE = "okta_source_user_unavailable"
ASSERTION_VALUE_UNRESOLVED = "okta_assertion_value_unresolved"
APPLICATION_USER_NAME_UNAVAILABLE = "okta_application_user_name_unavailable"
ELIGIBILITY_REASONS = (
    CLAIM_MAPPINGS_UNAVAILABLE,
    SOURCE_USER_UNAVAILABLE,
    APPLICATION_USER_NAME_UNAVAILABLE,
    ASSERTION_VALUE_UNRESOLVED,
)
SUBJECT_NAME_ID_ORIGIN = "subject_name_id"
APPLICATION_USER_NAME_ORIGIN = "application_user_name"
# The application user name of an assignment (`credentials.userName`). Okta's
# expression language calls it `appuser.userName`.
APPLICATION_USER_NAME_FIELD = ("appuser", "userName")
APPLICATION_USER_NAME_SOURCE = "appuser.userName"
# A claim value whose group tests cannot be proven for this user.
GROUP_MEMBERSHIP_UNPROVEN = "okta_group_membership_unproven"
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
    """Return the shared graph ID for an inbound SAML issuer entity ID.

    Okta permits multiple inbound IdPs in one environment to trust the same
    issuer.  The issuer is therefore identified by its byte-exact entity ID
    within the collecting Okta tenant, rather than by any one IdP that happens
    to reference it.  A digest keeps the graph ID safe and stable while
    preserving case-sensitive entity-ID identity before ``OktaNode`` applies
    its graph-wide ID normalization.
    """

    if not isinstance(tenant_domain, str) or not tenant_domain.strip():
        raise ValueError("tenant_domain is required for trusted issuer identity")

    identity = json.dumps(
        [tenant_domain.strip().casefold(), entity_id],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(identity.encode("ascii")).hexdigest()
    return f"okta:saml:trusted-issuer:{digest}"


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
        # Okta documents the Single sign-on URL as the default ACS. It has no index.
        acs_candidates.append((primary_acs_url, primary_acs_source, None, None, True))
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


def reads_application_user_name(origin: str | None, expression: Any) -> bool:
    """Tell whether a NameID mapping gives the application user name of the assignment.

    Okta sends `credentials.userName` of the assignment when the application has
    no `subjectNameIdTemplate`; the user name template only says how Okta built
    that name. `${user.userName}` in a `subjectNameIdTemplate` names the same
    value. It is not a field of the Okta user profile.
    """

    if origin == APPLICATION_USER_NAME_ORIGIN:
        return True
    field = _direct_profile_field(expression)
    return (
        origin == SUBJECT_NAME_ID_ORIGIN
        and field is not None
        and field[0] in {"user", "appuser"}
        and field[1].casefold() == "username"
    )


def saml_name_id_source(
    subject_template: str | None, user_name_template: str | None
) -> str | None:
    """Return the source field of the NameID that the two templates of an application give."""

    subject = _clean(subject_template)
    origin = SUBJECT_NAME_ID_ORIGIN if subject else APPLICATION_USER_NAME_ORIGIN
    expression = subject or _clean(user_name_template)
    if expression is None:
        return None
    if reads_application_user_name(origin, expression):
        return APPLICATION_USER_NAME_SOURCE
    return saml_match_source(expression)


def _states_email_format(name_id_format: str | None, format_source: str | None) -> bool:
    """Tell whether the `emailAddress` format makes the NameID value an email value.

    A configured format does. A format from the OIN catalog does not: Okta sent
    a value that is not an email address with the catalog format of Miro
    (SpecterOps/GlobalTechRange#1948, case B). The rule for such a value is
    open in SpecterOps/saml-og-research#273, so the value keeps the family of an
    `unspecified` NameID.
    """

    return name_id_format == EMAIL_NAME_ID_FORMAT and (
        format_source != NAME_ID_FORMAT_OIN_CATALOG
    )


def saml_claim_projection(
    *,
    source_property: str | None,
    expression: str | None,
    claim_type: str,
    name_id_format: str | None,
    mapping_origin: str | None = None,
    name_id_format_source: str | None = None,
) -> ClaimProjection | None:
    """Return an exact v0.4 native-property projection, if one is approved.

    The producer intentionally accepts only direct source/user expressions that
    match the source property already emitted on the normalized claim mapping.
    Transforms, appuser values, and ambiguous source declarations retain v0.3
    behavior and produce no v0.4 projection declaration. So does a NameID that
    is the application user name of the assignment: the contract projects
    properties of the user node only, and no tuple reads the assignment.
    """

    if reads_application_user_name(mapping_origin, expression):
        return None
    direct_field = _direct_profile_field(expression)
    if direct_field is None:
        return None
    source = f"{direct_field[0]}.{direct_field[1]}"
    property_name = _V0_4_PROJECTION_PROPERTIES.get(source)
    if source != source_property or property_name is None:
        return None

    if (
        claim_type == "name_id"
        and _states_email_format(name_id_format, name_id_format_source)
        and source in _V0_4_EMAIL_NAME_ID_SOURCES
    ):
        predicate = "email_address_nameid"
        output = "email_match_values"
        normalizer = "email_v1"
    else:
        predicate = "direct_untransformed"
        output = "match_values"
        normalizer = "source_exact_v1"

    return ClaimProjection(
        profile_id="openhound_okta_principal_property_v1",
        source=source,
        principal_node_property=property_name,
        predicate=predicate,
        output=output,
        normalizer=normalizer,
        scope="provider_mapping",
    )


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

    # A value is promoted only when it equals the profile login of this user,
    # after the same trim and case fold as the email value. An application user
    # name that differs from the login stays an exact match value only, and
    # without a profile login nothing is promoted (SpecterOps/saml-og-research#273).
    login_keys = {
        login.strip().casefold()
        for login in _source_exact_values(_profile_field(source_profile, "login"))
    }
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
        if trimmed.casefold() not in login_keys:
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
        if _states_email_format(
            name_id_format, _mapping_get(mapping, "name_id_format_source")
        ):
            return "email_match_values"
        if name_id_format == PERSISTENT_NAME_ID_FORMAT:
            return "scoped_exact_match_values"
        if direct_field == APPLICATION_USER_NAME_FIELD:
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


def saml_application_assertion_evidence(
    application_user: Any,
    claim_mappings: list[Any] | tuple[Any, ...],
    source_profile: Any = _MISSING,
    group_membership: MembershipCheck | None = None,
    aws_sources: AwsRoleSources | None = None,
) -> dict[str, Any]:
    """Resolve every source-proven outbound assertion value for one assignment.

    ``group_membership`` answers whether this user is in a group, for attribute
    expressions that test group membership. ``aws_sources`` carries the group
    data for the roles of an AWS Account Federation application.
    """

    mappings = list(claim_mappings)
    evidence: dict[str, Any] = {
        "match_values": [],
        "email_match_values": [],
        "upn_match_values": [],
        "entra_object_id_match_values": [],
        "scoped_exact_match_values": [],
        "incomplete_match_value_fields": [],
        "incomplete_reason": None,
        "unsafe_match_values": [],
        "source_properties": [],
        "claim_values": [],
    }

    # A SAML application always has a NameID mapping. An explicitly empty
    # preprocessed mapping set therefore means the authoritative configuration
    # was unavailable, not that the application asserts no identity values.
    if not mappings:
        evidence["incomplete_match_value_fields"] = list(_COMMON_ASSERTION_FIELDS)
        evidence["incomplete_reason"] = CLAIM_MAPPINGS_UNAVAILABLE
        return evidence

    incomplete_fields: set[str] = set()
    reasons: set[str] = set()
    aws_custom_ids: dict[str, str] = {}  # mapping ID to claim name
    # The native Role value is the same for every mapping, so it is made once.
    native_role = cache(
        partial(_aws_role_value, application_user, aws_sources),
    )
    native_session_name = partial(_aws_role_session_name, application_user)
    for mapping in mappings:
        origin = _mapping_get(mapping, "mapping_origin")
        if origin in {ROLE_ORIGIN, ROLE_SESSION_NAME_ORIGIN}:
            if mapping_id := _clean(_mapping_get(mapping, "id")):
                evidence["claim_values"].append(
                    _aws_claim_value(
                        mapping_id,
                        native_role if origin == ROLE_ORIGIN else native_session_name,
                    )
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
        application_user_name = reads_application_user_name(origin, expression)
        # Email promotion keys on the template's own source.login field, so an
        # appuser.userName template is never promoted from its shape. The email
        # rule for application user names is open (SpecterOps/saml-og-research#273).
        template_field = direct_field
        if application_user_name:
            # The value is the application user name of this assignment. The
            # template (a profile field or a function) says how Okta built it,
            # not where to read it, and a saved row can hold a stale source.
            direct_field = APPLICATION_USER_NAME_FIELD
            declared_source = None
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
                template_field,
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
                if application_user_name:
                    reasons.add(APPLICATION_USER_NAME_UNAVAILABLE)
                else:
                    reasons.add(
                        SOURCE_USER_UNAVAILABLE
                        if source_profile is None
                        else ASSERTION_VALUE_UNRESOLVED
                    )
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

        if family == "transient" and values:
            # SAML Core 2.0, section 8.3.8: a transient NameID is a temporary
            # value. The eligibility edge keeps it as unsafe evidence.
            evidence["match_values"].extend(values)
            evidence["unsafe_match_values"].extend(values)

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
                        else GROUP_MEMBERSHIP_UNPROVEN
                        if group_result is None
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
            # Item 6: Okta does not say if this statement or the application
            # user name wins.
            claim_value["incomplete"] = True
            claim_value["incomplete_reason"] = (
                IncompleteReason.ROLE_SESSION_NAME_SOURCE_UNPROVEN.value
            )

    evidence["match_values"] = _dedupe_exact(evidence["match_values"])
    evidence["unsafe_match_values"] = _dedupe_exact(evidence["unsafe_match_values"])
    for field_name in _COMMON_ASSERTION_FIELDS:
        evidence[field_name] = _dedupe_exact(evidence[field_name])
    evidence["source_properties"] = _dedupe_exact(evidence["source_properties"])
    evidence["incomplete_match_value_fields"] = [
        field_name
        for field_name in _COMMON_ASSERTION_FIELDS
        if field_name in incomplete_fields
    ]
    evidence["incomplete_reason"] = next(
        (reason for reason in ELIGIBILITY_REASONS if reason in reasons), None
    )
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


def _aws_role_session_name(application_user: Any) -> RoleValue:
    """Native `RoleSessionName` value of an AWS Account Federation assignment."""

    credentials = getattr(application_user, "credentials", None)
    value = role_session_name(getattr(credentials, "username", None))
    if value.reason:
        log_omitted_fact(
            logger,
            reason=value.reason.value,
            object_kind=nk.USER,
            object_id=application_user.id,
        )
    return value


def _aws_claim_value(
    mapping_id: str, native: Callable[[], RoleValue]
) -> dict[str, Any]:
    """Claim value for a mapping that the producer adds for the AWS application."""

    value = native()
    reason = value.reason
    return {
        "mapping_id": mapping_id,
        "match_values": list(value.match_values),
        "canonical_match_values": list(value.match_values),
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


def inbound_rule(assertion_field: str) -> AccountResolutionRuleFact:
    """Return the one rule that Okta proves: an assertion value equals the login.

    Collection stores its rendered text, and conversion builds the rule node
    from the same fact, so the two cannot differ.
    """
    return AccountResolutionRuleFact(
        conditions=(
            AccountResolutionCondition(
                template=ConditionTemplate.COMMON_TO_ACCOUNT_FIELD,
                assertion_field=assertion_field,
                account_name="login",
            ),
        )
    )


@dataclass(frozen=True)
class _AccountResolutionEvidence:
    assertion_field: str | None = None
    expression: str | None = None
    summary: str | None = None
    diagnostics: tuple[str, ...] = ()


def _empty_policy_filter(value: Any) -> bool:
    return value is None or value == "" or value == {} or value == []


def _account_resolution_evidence(identity_provider) -> _AccountResolutionEvidence:
    """Fail closed unless Okta fully proves automatic exact login matching."""

    if not is_saml_identity_provider(identity_provider):
        return _AccountResolutionEvidence()

    policy = getattr(identity_provider, "policy", None)
    if policy is None:
        return _AccountResolutionEvidence(
            diagnostics=("missing_identity_provider_policy",)
        )

    account_link = getattr(policy, "account_link", None)
    subject = getattr(policy, "subject", None)
    diagnostics: list[str] = []
    if not isinstance(account_link, dict):
        diagnostics.append("missing_policy.accountLink")
        account_link = {}
    if not isinstance(subject, dict):
        diagnostics.append("missing_policy.subject")
        subject = {}

    if _clean(account_link.get("action")) != "AUTO":
        diagnostics.append("policy.accountLink.action_must_be_AUTO")
    if not _empty_policy_filter(account_link.get("filter")):
        diagnostics.append("policy.accountLink.filter_is_scoped_or_unsupported")

    if _clean(subject.get("matchType")) != "USERNAME":
        diagnostics.append("policy.subject.matchType_must_be_USERNAME")
    if not _empty_policy_filter(subject.get("filter")):
        diagnostics.append("policy.subject.filter_is_unsupported")
    if not _empty_policy_filter(subject.get("matchAttribute")):
        diagnostics.append("policy.subject.matchAttribute_conflicts_with_username")
    if getattr(policy, "transformed_username_matching_enabled", None) is True:
        diagnostics.append("transformed_username_matching_is_unsupported")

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
        diagnostics.append("policy.subject.userNameTemplate_is_unsupported")

    if diagnostics:
        return _AccountResolutionEvidence(diagnostics=tuple(diagnostics))

    assert assertion_field is not None
    rendered = render_rule(inbound_rule(assertion_field).conditions)
    return _AccountResolutionEvidence(
        assertion_field=assertion_field,
        expression=rendered.expression,
        summary=rendered.summary,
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


def _name_id_format(app_name: Any, configured_format: str | None) -> tuple[str, str]:
    """Return the NameID Format of an application and where it comes from.

    A configured `subjectNameIdFormat` wins. Okta's API returns none for an
    application that has none, yet Okta still sends the default of the
    application type, which the OIN catalog records. With no catalog entry the
    format is `unknown`. Every other read of the format treats `unknown` like an
    `unspecified` format: it matches none of the format checks.
    """

    if configured_format:
        return configured_format, NAME_ID_FORMAT_CONFIGURED
    if catalog_format := default_name_id_format(app_name):
        return catalog_format, NAME_ID_FORMAT_OIN_CATALOG
    return UNKNOWN_NAME_ID_FORMAT, NAME_ID_FORMAT_UNKNOWN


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
        name_id_format, name_id_format_source = _name_id_format(
            application.name, native_format
        )
        rows.append(
            {
                "id": saml_claim_mapping_id(application.id, len(rows)),
                "app_id": application.id,
                "app_name": application.name,
                "app_label": application.label,
                "claim_name": "NameID",
                "mapping_type": "name_id",
                "mapping_origin": (
                    SUBJECT_NAME_ID_ORIGIN
                    if subject_template
                    else APPLICATION_USER_NAME_ORIGIN
                ),
                "claim_type": "name_id",
                "source_property": saml_name_id_source(
                    subject_template, user_name_template
                ),
                "expression": subject_template or user_name_template,
                "name_id_format": native_format,
                "format": name_id_format,
                "format_was_omitted": native_format is None,
                "name_id_format_source": name_id_format_source,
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
            "index": route.index,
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
        if not acs_url:
            continue
        # A repeated URL is another entry of one endpoint (SAML Metadata 2.0,
        # section 2.2.3). Keep it: conversion merges the entries of an endpoint.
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
                "index": route["index"],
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
