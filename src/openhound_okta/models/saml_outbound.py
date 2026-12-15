"""Facts for the outbound SAML graph: Okta applications as SAML identity providers.

Every outbound ``SAML_*`` node and edge comes from ``openhound-saml-producer``.
This module maps the collected rows and the lookup tables to the library's
facts. A fact that the collector cannot prove is left out. The provider node
names it in ``omitted_facts``, and ``log_omitted_fact`` writes one log line.
A bad row of one object never stops the conversion.
"""

import logging
from collections.abc import Iterable, Iterator
from functools import cached_property
from typing import Any

from openhound.core.models.entries_dataclass import Edge
from openhound_saml_producer import (
    ISSUER_OMITTED_MISSING_ROW,
    NODE_DEFS,
    ROUTE_OMITTED_CONFLICTING_PROPERTIES,
    BuildWarning,
    ClaimMappingFact,
    ClaimValueFact,
    EligibilityFact,
    FederationProviderFact,
    IssuerFact,
    RouteFact,
    SamlNode,
    WarningCode,
    edge_defs,
    log_build_warning,
    log_omitted_fact,
)
from openhound_saml_producer.contract import (
    MAX_VALUES_PER_MATCH_PROPERTY,
    Coverage,
    NodeKind,
)
from openhound_saml_producer.eligibility_v04 import (
    MAX_OPERANDS_PER_BRANCH,
    OKTA_PROFILE_ID,
)
from openhound_saml_producer.facts import SetBranch, SetOperand, SetPolicyFact
from openhound_saml_producer.idp import (
    claim_mapping_node,
    federation_provider_edges,
    federation_provider_node,
    federation_provider_principal_edges,
    set_grant_edges,
)
from openhound_saml_producer.shared import acs_node, issuer_node
from pydantic import ConfigDict, Field, model_validator

from openhound_okta.graph import OktaOwnedEdgePath
from openhound_okta.kinds import nodes as nk
from openhound_okta.lookup import OktaLookup
from openhound_okta.main import app
from openhound_okta.models.saml import (
    APPLICATION_USER_NAME_SOURCE,
    APPLICATION_USER_NAME_UNAVAILABLE,
    ASSERTION_VALUE_UNRESOLVED,
    CLAIM_MAPPINGS_UNAVAILABLE,
    SOURCE_USER_UNAVAILABLE,
    UNSPECIFIED_ATTRIBUTE_NAME_FORMAT,
    UNSPECIFIED_NAME_ID_FORMAT,
    reads_application_user_name,
    saml_claim_projection,
)
from openhound_okta.models.saml_common import (
    ISSUER_OMITTED_INVALID_VALUE,
    PRODUCER,
    ROUTE_OMITTED_INVALID_ENDPOINT,
    ROUTE_OMITTED_MISSING_ROW,
    SamlAsset,
    environment_id,
    merge_routes,
    usable,
)
from openhound_okta.saml_eligibility import SAML_GROUP_ELIGIBILITY_MODE_SHADOW

logger = logging.getLogger(__name__)

# Codes that the library has no standard value for.
ISSUER_OMITTED_NO_CONCRETE_VALUE = "okta_issuer_omitted_no_concrete_value"
ROUTE_OMITTED_MISSING_EVIDENCE = "okta_route_omitted_missing_evidence"
# The reason of a claim value that has more values than the contract allows.
VALUE_LIST_OVER_LIMIT = "value_list_over_limit"
# A log reason that is not a mark. The route is written.
ROUTE_OVERRIDES_EVIDENCE = "route_overrides_conflicting_evidence"
# Codes of the v0.4 shadow group grants. The grants of an application come from
# one policy, so the collector writes all of them or none.
SET_GRANTS_OMITTED_MISSING_ROW = "okta_set_grants_omitted_missing_row"
SET_GRANTS_OMITTED_OVER_LIMIT = "okta_set_grants_omitted_over_limit"
SET_GRANTS_OMITTED_LOOKUP_OUTDATED = "okta_set_grants_omitted_lookup_outdated"

# Diagnostics of the provider row (`saml_federation_provider_row`) by their effect.
_ISSUER_UNRESOLVED = frozenset(
    {
        "conflicting_concrete_issuer_evidence",
        "unresolved_idp_issuer_expression",
        "missing_issuer_evidence",
    }
)
_ROUTE_CONFLICTS = frozenset(
    {
        "conflicting_explicit_sp_entity_fields",
        "partial_explicit_acs_conflicts_with_oin_route",
        "partial_explicit_sp_entity_conflicts_with_oin_route",
    }
)
# The explicit route wins, so the route is written.
_ROUTE_OVERRIDDEN = "explicit_generic_route_overrides_conflicting_oin_route"

_ELIGIBILITY_FAMILIES = (
    "email_match_values",
    "upn_match_values",
    "entra_object_id_match_values",
    "scoped_exact_match_values",
)
_ELIGIBILITY_LISTS = ("match_values", "unsafe_match_values", *_ELIGIBILITY_FAMILIES)
_CLAIM_VALUE_LISTS = ("match_values", "canonical_match_values", "unsafe_match_values")
# Causes that belong to one assignment. The log has one line for each.
_LOGGED_ELIGIBILITY_REASONS = frozenset(
    {SOURCE_USER_UNAVAILABLE, APPLICATION_USER_NAME_UNAVAILABLE}
)


def log_warning(warning: BuildWarning) -> None:
    """Log a library warning, except the two that would repeat for every user.

    An unresolved issuer is logged once for the provider with its reason. An
    eligibility edge with no value gives `match_values_empty` for each user of
    an application whose NameID the collector cannot read.
    """
    if warning.code not in (
        WarningCode.ISSUER_UNRESOLVED,
        WarningCode.MATCH_VALUES_EMPTY,
    ):
        log_build_warning(logger, warning)


def provider_title(app_label: str | None, app_name: str) -> str:
    """Return the text that names a provider: the label, or the name if it is blank.

    The provider node and the titles of its claim mappings use this one value,
    so they agree for a label with outer spaces or with spaces only.
    """
    return (app_label or "").strip() or app_name.strip()


class ProviderFacts:
    """The provider, issuer, and route facts that the collected rows prove."""

    def __init__(
        self, lookup: OktaLookup, row: "SamlFederationProvider", *, shadow: bool
    ) -> None:
        self.app_id = row.app_id
        self.omitted: list[str] = []
        self.issuer = self._issuer(lookup, row)
        self.routes = self._routes(lookup, row)
        self._diagnostics(row.route_diagnostics)
        # Only the shadow mode reads the group assignments, and only an active
        # application gives grants.
        self.group_ids = self._group_ids(lookup) if shadow and row.enabled else ()
        if not row.claim_mapping_ids:
            # The same cause marks every eligibility edge of the application.
            log_omitted_fact(
                logger,
                reason=CLAIM_MAPPINGS_UNAVAILABLE,
                object_kind=nk.APPLICATION,
                object_id=row.app_id,
                detail="no claim mapping rows",
            )
        self.provider = FederationProviderFact(
            environment_id=environment_id(lookup),
            native_key=row.app_id,
            native_kind=nk.APPLICATION,
            native_object_id=row.app_id,
            name=provider_title(row.app_label, row.app_name),
            enabled=row.enabled,
            entity_id=self.issuer.entity_id if self.issuer else None,
            omitted_facts=self.omitted,
            extras={"okta_app_name": row.app_name, "okta_app_status": row.app_status},
        )

    def _omit(self, reason: str, detail: str | None = None) -> None:
        """Mark an omitted fact on the provider node and log it once."""
        self.omitted.append(reason)
        log_omitted_fact(
            logger,
            reason=reason,
            object_kind=nk.APPLICATION,
            object_id=self.app_id,
            detail=detail,
        )

    def _issuer(
        self, lookup: OktaLookup, row: "SamlFederationProvider"
    ) -> IssuerFact | None:
        unresolved = sorted(
            _ISSUER_UNRESOLVED.intersection(row.issuer_resolution_diagnostics)
        )
        if unresolved:
            self._omit(ISSUER_OMITTED_NO_CONCRETE_VALUE, ", ".join(unresolved))
            return None
        if not row.issuer_id:
            return None
        entity_id = lookup.saml_app_issuer(row.issuer_id)
        if entity_id is None:
            self._omit(ISSUER_OMITTED_MISSING_ROW)
        elif not usable(entity_id):
            self._omit(ISSUER_OMITTED_INVALID_VALUE)
        else:
            return IssuerFact(entity_id=entity_id)
        return None

    def _routes(
        self, lookup: OktaLookup, row: "SamlFederationProvider"
    ) -> list[RouteFact]:
        """Return one route for each endpoint, with the properties that rows agree on."""
        rows = lookup.saml_app_routes(row.app_id)
        for route_id in sorted(set(row.acs_ids) - {route[0] for route in rows}):
            self._omit(ROUTE_OMITTED_MISSING_ROW, f"route {route_id}")
        return merge_routes(
            rows,
            object_kind=nk.APPLICATION,
            object_id=self.app_id,
            on_invalid=lambda route_id: self._omit(
                ROUTE_OMITTED_INVALID_ENDPOINT, f"route {route_id}"
            ),
        )

    def _group_ids(self, lookup: OktaLookup) -> tuple[str, ...]:
        """Return the upper-case IDs of the groups assigned to the application.

        The identity keys of a grant come from every group of the policy, so a
        policy with a group that has no group row, or with more groups than the
        contract allows, gives no grants at all.
        """
        if not lookup.has_saml_group_assignment_sets():
            self._omit(
                SET_GRANTS_OMITTED_LOOKUP_OUTDATED,
                "the lookup has no saml_group_assignment_sets table; run preproc again",
            )
            return ()
        assigned = lookup.saml_group_assignment_set(self.app_id)
        if assigned is None:
            return ()
        assigned_ids, missing = assigned
        if missing:
            self._omit(SET_GRANTS_OMITTED_MISSING_ROW, f"{missing} groups have no row")
            return ()
        group_ids = tuple(sorted({group_id.upper() for group_id in assigned_ids}))
        if len(group_ids) > MAX_OPERANDS_PER_BRANCH:
            self._omit(SET_GRANTS_OMITTED_OVER_LIMIT, f"{len(group_ids)} groups")
            return ()
        return group_ids

    def _diagnostics(self, diagnostics: Iterable[str]) -> None:
        """Mark the route evidence that the collector did not have."""
        for diagnostic in diagnostics:
            if diagnostic in _ROUTE_CONFLICTS:
                self._omit(ROUTE_OMITTED_CONFLICTING_PROPERTIES, diagnostic)
            elif diagnostic == _ROUTE_OVERRIDDEN:
                log_omitted_fact(
                    logger,
                    reason=ROUTE_OVERRIDES_EVIDENCE,
                    object_kind=nk.APPLICATION,
                    object_id=self.app_id,
                    detail=diagnostic,
                )
            else:
                self._omit(ROUTE_OMITTED_MISSING_EVIDENCE, diagnostic)


# The library declares the edges of a provider and of its users in one call. The
# assignment asset writes the user edges, so it declares them.
_PROVIDER_EDGE_DEFS = edge_defs(
    NodeKind.FEDERATION_PROVIDER, native_kind=nk.APPLICATION, principal_kinds=[nk.USER]
)
ASSIGNMENT_EDGE_DEFS = [d for d in _PROVIDER_EDGE_DEFS if d.start == nk.USER]
# The v0.4 grant of a group. The user principals are left out, because the
# library would add an exception edge for them that the collector never writes.
_GROUP_GRANT_EDGE_DEFS = [
    d
    for d in edge_defs(
        NodeKind.FEDERATION_PROVIDER, native_kind=nk.APPLICATION, set_kinds=[nk.GROUP]
    )
    if d.start == nk.GROUP
]


@app.asset(
    node=NODE_DEFS[NodeKind.FEDERATION_PROVIDER],
    edges=[
        *(d for d in _PROVIDER_EDGE_DEFS if d.start != nk.USER),
        *_GROUP_GRANT_EDGE_DEFS,
    ],
)
class SamlFederationProvider(SamlAsset):
    """The SAML identity provider that an Okta application implements.

    This asset writes the provider node and the edges that leave it: its issuer,
    its routes, and its claim mappings. The edges to the users come from the
    application assignments (`outbound_assignment_edges`). In shadow mode it also
    writes the v0.4 grants of the groups that are assigned to the application.
    """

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

    @cached_property
    def _facts(self) -> ProviderFacts:
        shadow = (
            getattr(self, "_extras", {}).get("saml_group_eligibility_mode")
            == SAML_GROUP_ELIGIBILITY_MODE_SHADOW
        )
        return ProviderFacts(self._lookup, self, shadow=shadow)

    @property
    def as_node(self) -> SamlNode:
        return federation_provider_node(PRODUCER, self._facts.provider)

    @property
    def edges(self) -> list[Edge]:
        facts = self._facts
        edges, warnings = federation_provider_edges(
            PRODUCER,
            facts.provider,
            native=OktaOwnedEdgePath(value=self.app_id, match_by="id"),
            issuer=facts.issuer,
            routes=facts.routes,
            claim_mapping_keys=self.claim_mapping_ids,
        )
        for warning in warnings:
            log_warning(warning)
        if facts.group_ids:
            edges += set_grant_edges(
                PRODUCER, facts.provider, self._group_policy(facts)
            )
        return edges

    def _group_policy(self, facts: ProviderFacts) -> SetPolicyFact:
        """Return the policy that grants the application to its assigned groups.

        The collector cannot prove any coverage, so every value is `unproven`.
        The correlator then keeps the expanded user edges as the authority.
        """
        environment = facts.provider.environment_id
        return SetPolicyFact(
            profile_id=OKTA_PROFILE_ID,
            source_instance=environment,
            authority_id=f"https://{self._extras['tenant'].lower()}",
            policy_evaluability="static_incomplete",
            membership_coverage=Coverage.UNPROVEN,
            principal_reachability_coverage=Coverage.UNPROVEN,
            principal_exclusion_coverage=Coverage.UNPROVEN,
            policy_evaluation_coverage=Coverage.UNPROVEN,
            claim_evidence_coverage=Coverage.UNPROVEN,
            branch=SetBranch(
                operands=[
                    SetOperand(
                        set_id=group_id, set_kind=nk.GROUP, environment_id=environment
                    )
                    for group_id in facts.group_ids
                ]
            ),
        )


@app.asset(node=NODE_DEFS[NodeKind.ISSUER])
class SamlIssuer(SamlAsset):
    """Row of the issuer of an Okta application. The node is shared."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    app_id: str
    app_name: str
    app_label: str
    entity_id: str
    source_object_kind: str = nk.APPLICATION

    @property
    def as_node(self) -> SamlNode | None:
        # A blank issuer has no node. The provider row names the omission.
        if not usable(self.entity_id):
            return None
        return issuer_node(
            PRODUCER, environment_id(self._lookup), IssuerFact(entity_id=self.entity_id)
        )

    @property
    def edges(self) -> Iterable[Edge]:
        return ()


@app.asset(node=NODE_DEFS[NodeKind.ASSERTION_CONSUMER_SERVICE])
class SamlAssertionConsumerService(SamlAsset):
    """Row of an ACS route of an Okta application. The node is shared."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    app_id: str
    app_name: str
    app_label: str
    acs_url: str
    sp_entity_id: str
    index: int | None = None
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
    def as_node(self) -> SamlNode | None:
        if not (usable(self.acs_url) and usable(self.sp_entity_id)):
            return None
        return acs_node(
            PRODUCER,
            environment_id(self._lookup),
            RouteFact(acs_url=self.acs_url, sp_entity_id=self.sp_entity_id),
        )

    @property
    def edges(self) -> Iterable[Edge]:
        return ()


@app.asset(node=NODE_DEFS[NodeKind.CLAIM_MAPPING])
class SamlClaimMapping(SamlAsset):
    """Row of a claim mapping of an Okta application."""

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
    name_id_format_source: str | None = None
    name_format: str | None = None
    name_format_was_omitted: bool | None = None

    @property
    def as_node(self) -> SamlNode:
        is_name_id = self.claim_type == "name_id"
        # Only the shadow mode declares how the correlator projects the value.
        shadow = (
            getattr(self, "_extras", {}).get("saml_group_eligibility_mode")
            == SAML_GROUP_ELIGIBILITY_MODE_SHADOW
        )
        projection = (
            saml_claim_projection(
                source_property=self.source_property,
                expression=self.expression,
                claim_type=self.claim_type,
                name_id_format=self.format,
                mapping_origin=self.mapping_origin,
                name_id_format_source=self.name_id_format_source,
            )
            if shadow
            else None
        )
        # The row has no format when the format is not known, and an older
        # collector can leave it out. The library needs an effective NameID
        # Format and has no way to say "not known". Until it has one, the
        # omitted-format default stands in and `okta_name_id_format_source`
        # says that the format is not known.
        format_ = self.format or UNSPECIFIED_NAME_ID_FORMAT
        name_format = self.name_format or UNSPECIFIED_ATTRIBUTE_NAME_FORMAT
        fact = ClaimMappingFact(
            environment_id=environment_id(self._lookup),
            native_key=self.id,
            native_object_id=self.id,
            claim_type=self.claim_type,
            claim_name=self.claim_name,
            format=format_ if is_name_id else None,
            format_was_omitted=(
                (self.format_was_omitted or not self.format) if is_name_id else None
            ),
            name_format=None if is_name_id else name_format,
            name_format_was_omitted=(
                None
                if is_name_id
                else (self.name_format_was_omitted or not self.name_format)
            ),
            source_field=(
                APPLICATION_USER_NAME_SOURCE
                if reads_application_user_name(self.mapping_origin, self.expression)
                else self.source_property
            ),
            summary=f"{self.claim_name} claim of {self.app_label}",
            # Same text as the provider node name, so the title names that provider.
            provider_label=provider_title(self.app_label, self.app_name),
            projection=projection,
            extras={
                "okta_expression": self.expression,
                "okta_mapping_origin": self.mapping_origin,
                "okta_name_id_format_source": self.name_id_format_source,
            },
        )
        return claim_mapping_node(PRODUCER, fact)

    @property
    def edges(self) -> Iterable[Edge]:
        return ()


def _log_over_limit(principal: OktaOwnedEdgePath) -> None:
    """Log the user whose values the contract limit cuts. The cause is the user's."""
    log_omitted_fact(
        logger,
        reason=VALUE_LIST_OVER_LIMIT,
        object_kind=nk.USER,
        object_id=principal.value,
    )


def _over_limit(item: dict[str, Any], names: tuple[str, ...]) -> bool:
    """Tell whether a list of the item has more values than the contract allows."""
    return max(map(len, map(item.__getitem__, names))) > MAX_VALUES_PER_MATCH_PROPERTY


def _eligibility_fact(
    principal: OktaOwnedEdgePath,
    evidence: dict[str, Any],
    source_field: str | None,
    scope: str,
) -> EligibilityFact:
    """Return the eligibility fact of one assignment from its evidence."""
    if _over_limit(evidence, _ELIGIBILITY_LISTS):
        # A guess is not evidence. The families are incomplete.
        _log_over_limit(principal)
        evidence = {
            **evidence,
            **{name: [] for name in _ELIGIBILITY_LISTS},
            "incomplete_match_value_fields": list(_ELIGIBILITY_FAMILIES),
            "incomplete_reason": ASSERTION_VALUE_UNRESOLVED,
        }
    return EligibilityFact(
        principal=principal,
        match_values=evidence["match_values"],
        unsafe_match_values=evidence["unsafe_match_values"],
        email_match_values=evidence["email_match_values"],
        upn_match_values=evidence["upn_match_values"],
        entra_object_id_match_values=evidence["entra_object_id_match_values"],
        scoped_exact_match_values=evidence["scoped_exact_match_values"],
        incomplete_match_value_fields=evidence["incomplete_match_value_fields"],
        incomplete_reason=evidence["incomplete_reason"],
        source_field=source_field,
        assignment_source=(
            "direct_assignment" if scope == "USER" else "group_assignment"
        ),
        extras={"okta_source_properties": evidence["source_properties"] or None},
    )


def _claim_value_fact(
    principal: OktaOwnedEdgePath, claim_value: dict[str, Any]
) -> ClaimValueFact:
    """Return the fact of one claim value from its evidence."""
    if _over_limit(claim_value, _CLAIM_VALUE_LISTS):
        _log_over_limit(principal)
        claim_value = {
            **claim_value,
            **{name: [] for name in _CLAIM_VALUE_LISTS},
            "incomplete": True,
            "incomplete_reason": VALUE_LIST_OVER_LIMIT,
        }
    return ClaimValueFact(
        principal=principal,
        mapping_native_key=claim_value["mapping_id"],
        match_values=claim_value["match_values"],
        canonical_match_values=claim_value["canonical_match_values"],
        unsafe_match_values=claim_value["unsafe_match_values"],
        incomplete=claim_value["incomplete"],
        incomplete_reason=claim_value.get("incomplete_reason"),
        source_field=claim_value["source_property"],
    )


def outbound_assignment_edges(
    lookup: OktaLookup,
    *,
    user_id: str,
    app_id: str,
    app_name: str,
    scope: str,
    source_field: str | None,
    evidence: dict[str, Any],
) -> Iterator[Edge]:
    """Yield the eligibility edge and the claim value edges of one assignment.

    OpenHound reads one assignment row at a time, so each call gives the library
    the facts of one row. The library keeps no list of edges between the calls.
    """
    principal = OktaOwnedEdgePath(value=user_id, match_by="id")
    eligibility = _eligibility_fact(principal, evidence, source_field, scope)
    claims = [_claim_value_fact(principal, value) for value in evidence["claim_values"]]
    if (reason := eligibility.incomplete_reason) in _LOGGED_ELIGIBILITY_REASONS:
        log_omitted_fact(
            logger,
            reason=reason,
            object_kind=nk.USER,
            object_id=user_id,
        )
    provider = FederationProviderFact(
        environment_id=environment_id(lookup),
        native_key=app_id,
        native_kind=nk.APPLICATION,
        native_object_id=app_id,
        name=app_name,
        enabled=True,  # only an active application gives assignment edges
    )
    yield from federation_provider_principal_edges(
        PRODUCER,
        provider,
        [eligibility, *claims],
        claim_mapping_keys=(),
        on_warning=log_warning,
    )
