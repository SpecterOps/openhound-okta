"""Facts for the inbound SAML graph: Okta as the service provider of an IdP.

Every inbound ``SAML_*`` node and edge comes from ``openhound-saml-producer``.
This module maps the collected rows and the lookup tables to the library's
facts. A fact that the collector cannot prove is left out. The provider node
names it in ``omitted_facts``, and ``log_omitted_fact`` writes one log line.
A bad row of one object never stops the conversion.
"""

import logging
from collections.abc import Iterable, Iterator
from functools import cached_property
from itertools import batched

from openhound.core.asset import BaseAsset
from openhound.core.models.entries_dataclass import Edge, EdgePath
from openhound_saml_producer import (
    CONFLICTING_ACCOUNT_RECORDS,
    ISSUER_OMITTED_MISSING_ROW,
    NODE_DEFS,
    ROUTE_OMITTED_CONFLICTING_PROPERTIES,
    RULE_OMITTED_UNKNOWN_EXPRESSION,
    AccountFact,
    BuildWarning,
    IssuerFact,
    Producer,
    RouteFact,
    SamlNode,
    ServiceProviderFact,
    WarningCode,
    edge_defs,
    log_build_warning,
    log_omitted_fact,
)
from openhound_saml_producer.account_resolution import render_rule
from openhound_saml_producer.contract import (
    AccountField,
    AssertionField,
    NodeKind,
)
from openhound_saml_producer.facts import (
    AccountFieldFact,
)
from openhound_saml_producer.identity import shared_acs_id
from openhound_saml_producer.shared import acs_node, issuer_node
from openhound_saml_producer.sp import (
    account_resolution_field_node,
    account_resolution_rule_node,
    service_provider_edges,
    service_provider_node,
)
from pydantic import ConfigDict, Field, PrivateAttr

from openhound_okta.graph import SAML_SOURCE_KIND, OktaOwnedEdgePath
from openhound_okta.kinds import edges as ek
from openhound_okta.kinds import nodes as nk
from openhound_okta.lookup import InboundAccount, OktaLookup
from openhound_okta.main import app
from openhound_okta.models.saml import (
    SamlAssertionConsumerService,
    inbound_rule,
    normalize_okta_account_state,
    saml_account_resolution_rule_id,
    saml_idp_user_identity_evidence,
    saml_match_source,
)

logger = logging.getLogger(__name__)

INBOUND_PRODUCER = Producer(
    name="okta",
    extension="openhound-okta",
    prefix="okta_",
    technology="okta",
    source_kind=SAML_SOURCE_KIND,
)
LINK_SOURCE = "GET /api/v1/idps/{idpId}/users"
"""The API call that proves a direct link between an IdP and an account."""
ACCOUNT_BATCH_SIZE = 500
"""Accounts per library call. The library builds each call's edges in a list."""

# Codes that the library has no standard value for. The prefix is the one that
# the producer registered for this extension.
ISSUER_OMITTED_INVALID_VALUE = "okta_issuer_omitted_invalid_value"
PROVIDER_EVIDENCE_REPEATED_ROWS = "okta_provider_evidence_repeated_rows"
ROUTE_OMITTED_INVALID_ENDPOINT = "okta_route_omitted_invalid_endpoint"
ROUTE_OMITTED_MISSING_ROW = "okta_route_omitted_missing_row"
RULE_OMITTED_MISSING_ROW = "okta_rule_omitted_missing_row"
RULE_OMITTED_UNSUPPORTED_POLICY = "okta_rule_omitted_unsupported_policy"

_ASSERTION_FIELDS = (AssertionField.EMAIL, AssertionField.SCOPED_EXACT)
_LINK_FAMILIES = (
    AccountField.EMAIL,
    AccountField.ENTRA_OBJECT_ID,
    AccountField.SCOPED_EXACT,
)


def environment_id(lookup: OktaLookup) -> str:
    """Return the ID of the Okta organization node, the environment of every fact."""
    org_id = lookup.org_id()
    if not org_id:
        raise ValueError("Okta organization ID is required for inbound SAML facts")
    return org_id.upper()


def usable(value: str) -> bool:
    """Tell whether the library accepts a value as part of a node ID.

    SAML Core 2.0, section 1.3.1: a string has one non-whitespace character.
    The library also rejects a line feed, so one bad row cannot stop a run.
    """
    return bool(value.strip()) and "\n" not in value


def inbound_assertion_field(expression: str) -> str | None:
    """Return the assertion field of a collected rule, or None if it is unknown."""
    for field in _ASSERTION_FIELDS:
        if render_rule(inbound_rule(field).conditions).expression == expression:
            return field.value
    return None


def provider_fact(
    lookup: OktaLookup,
    idp_id: str,
    name: str,
    *,
    enabled: bool | None = True,
    entity_id: str | None = None,
    assertion_field: str | None = None,
    idp_type: str | None = None,
    idp_status: str | None = None,
    omitted: list[str] | None = None,
) -> ServiceProviderFact:
    """Describe the service provider of one Okta IdP, the same at every use."""
    return ServiceProviderFact(
        environment_id=environment_id(lookup),
        native_key=idp_id,
        native_kind=nk.IDP,
        native_object_id=idp_id,
        name=name,
        enabled=enabled,
        entity_id=entity_id,
        rules=(inbound_rule(assertion_field),) if assertion_field else (),
        omitted_facts=omitted or (),
        extras={"okta_idp_type": idp_type, "okta_idp_status": idp_status},
    )


class InboundFacts:
    """The provider, issuer, and route facts that the collected rows prove."""

    def __init__(self, lookup: OktaLookup, row: "SamlServiceProvider") -> None:
        self.idp_id = row.idp_id
        self.omitted: list[str] = []
        # Rows of one IdP that disagree prove nothing: write its identity only.
        self.repeated = lookup.provider_rows_disagree(row.idp_id)
        if self.repeated:
            self._omit(row.idp_id, PROVIDER_EVIDENCE_REPEATED_ROWS)
            self.issuer, self.routes = None, []
            self.provider = provider_fact(
                lookup, row.idp_id, row.idp_id, enabled=None, omitted=self.omitted
            )
            return
        self.issuer = self._issuer(lookup, row)
        assertion_field = self._rule(lookup, row)
        self.routes = self._routes(lookup, row)
        self.provider = provider_fact(
            lookup,
            row.idp_id,
            row.idp_name,
            enabled=row.enabled,
            entity_id=row.sp_entity_id,
            assertion_field=assertion_field,
            idp_type=row.idp_type,
            idp_status=row.idp_status,
            omitted=self.omitted,
        )

    def _omit(self, idp_id: str, reason: str, detail: str | None = None) -> None:
        """Mark an omitted fact on the provider node and log it once."""
        self.omitted.append(reason)
        log_omitted_fact(
            logger, reason=reason, object_kind=nk.IDP, object_id=idp_id, detail=detail
        )

    def _issuer(
        self, lookup: OktaLookup, row: "SamlServiceProvider"
    ) -> IssuerFact | None:
        if not row.issuer_id:
            return None
        entity_id = lookup.saml_trusted_issuer(row.issuer_id)
        if entity_id is None:
            self._omit(row.idp_id, ISSUER_OMITTED_MISSING_ROW)
        elif not usable(entity_id):
            self._omit(row.idp_id, ISSUER_OMITTED_INVALID_VALUE)
        else:
            return IssuerFact(entity_id=entity_id)
        return None

    def _rule(self, lookup: OktaLookup, row: "SamlServiceProvider") -> str | None:
        """Return the assertion field of the proven rule, or None."""
        if row.account_resolution_diagnostics:
            # The names are fixed policy checks, not values of the tenant.
            self._omit(
                row.idp_id,
                RULE_OMITTED_UNSUPPORTED_POLICY,
                ", ".join(row.account_resolution_diagnostics),
            )
            return None
        if not row.account_resolution_rule_id:
            return None
        expression = lookup.saml_account_resolution_expression(
            row.account_resolution_rule_id
        )
        if expression is None:
            self._omit(row.idp_id, RULE_OMITTED_MISSING_ROW)
            return None
        if (field := inbound_assertion_field(expression)) is None:
            self._omit(row.idp_id, RULE_OMITTED_UNKNOWN_EXPRESSION)
        return field

    def _routes(
        self, lookup: OktaLookup, row: "SamlServiceProvider"
    ) -> list[RouteFact]:
        """Return one route per endpoint, without an endpoint that rows contradict."""
        rows = lookup.saml_sp_routes(row.idp_id)
        for route_id in sorted(set(row.acs_ids) - {route[0] for route in rows}):
            self._omit(row.idp_id, ROUTE_OMITTED_MISSING_ROW, f"route {route_id}")
        routes: dict[str, RouteFact] = {}
        conflicts: set[str] = set()
        for route_id, acs_url, sp_entity_id, binding, index, is_default, source in rows:
            if not (usable(acs_url) and usable(sp_entity_id)):
                self._omit(
                    row.idp_id, ROUTE_OMITTED_INVALID_ENDPOINT, f"route {route_id}"
                )
                continue
            route = RouteFact(
                acs_url=acs_url,
                sp_entity_id=sp_entity_id,
                binding=binding,
                is_default=is_default,
                index=index,
                route_source=source,
            )
            endpoint = shared_acs_id(acs_url, sp_entity_id)
            if routes.setdefault(endpoint, route) != route:
                conflicts.add(endpoint)
        for endpoint in conflicts:
            del routes[endpoint]
            self._omit(
                row.idp_id,
                ROUTE_OMITTED_CONFLICTING_PROPERTIES,
                "one endpoint has routes with different properties",
            )
        return list(routes.values())

    def account_edges(self, lookup: OktaLookup) -> Iterator[Edge]:
        """Stream the account edges of the provider, one batch at a time."""
        accounts = lookup.iter_inbound_accounts(
            self.idp_id, with_rule=bool(self.provider.rules)
        )
        for batch in batched(accounts, ACCOUNT_BATCH_SIZE):
            yield from self._batch_edges(batch)

    def _batch_edges(self, batch: tuple[InboundAccount, ...]) -> Iterator[Edge]:
        """Build the account and login edges of one batch of accounts."""
        facts: list[AccountFact] = []
        # A user that Okta linked to the provider is not a rule candidate, even
        # when the link gives no usable evidence. Such an account keeps only its
        # login edge.
        login_only: set[str] = set()
        for account in batch:
            fact = account_fact(account, with_rule=bool(self.provider.rules))
            if fact is None:
                continue
            facts.append(fact)
            if account.link and not fact.direct_binding and not fact.incomplete_reason:
                login_only.add(account.id.upper())
        edges, warnings = service_provider_edges(
            INBOUND_PRODUCER,
            self.provider,
            native=None,
            trusted_issuer=None,
            routes=(),
            accounts=facts,
        )
        _log_warnings(warnings)
        for edge in edges:
            if edge.kind == ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE:
                yield edge
            elif (
                edge.kind == ek.SAML_HAS_ACCOUNT
                and isinstance(edge.end, EdgePath)
                and edge.end.value not in login_only
            ):
                yield edge


_QUIET_WARNINGS = frozenset(
    {WarningCode.RULE_FIELD_HAS_NO_ACCOUNT_VALUES, WarningCode.ACCOUNT_STATE_UNKNOWN}
)


def _log_warnings(warnings: Iterable[BuildWarning]) -> None:
    """Log the library's warnings, except two that are not problems of the data.

    Each call sees only one batch of accounts, so a field can lack values in it.
    Okta also has more account states than the contract, so many accounts warn.
    """
    for warning in warnings:
        if warning.code not in _QUIET_WARNINGS:
            log_build_warning(logger, warning)


def account_fact(account: InboundAccount, *, with_rule: bool) -> AccountFact | None:
    """Combine the login and the link of one account into one fact.

    Rows of one account that disagree give no proven value. The edge says why
    with ``incomplete_reason``, and the account is not a direct link.
    """
    login = account.login.strip() if account.login and with_rule else None
    login_values = [login] if login and not account.login_conflict else []
    login_unproven = with_rule and account.login_conflict
    fields = (
        (
            AccountFieldFact(
                name="login",
                match_values=login_values,
                canonical_match_values=login_values,
                incomplete=login_unproven,
                incomplete_reason=CONFLICTING_ACCOUNT_RECORDS
                if login_unproven
                else None,
            ),
        )
        if login_values or login_unproven
        else ()
    )
    link = account.link if account.link and account.link.supports_direct else None
    evidence = (
        saml_idp_user_identity_evidence(link)
        if link and not link.evidence_conflict
        else None
    )
    link_unproven = link is not None and link.evidence_conflict
    if not (fields or evidence or link_unproven):
        return None
    for unproven, detail in (
        (login_unproven, "login"),
        (link_unproven, "provider link"),
    ):
        if unproven:
            log_omitted_fact(
                logger,
                reason=CONFLICTING_ACCOUNT_RECORDS,
                object_kind=nk.USER,
                object_id=account.id,
                detail=f"{detail} rows disagree",
            )
    typed = evidence or {}
    match_values = typed.get("match_values") or ([] if link else login_values)
    direct = any(
        typed.get(name)
        for name in (
            "email_match_values",
            "entra_object_id_match_values",
            "scoped_exact_match_values",
        )
    )
    return AccountFact(
        account=OktaOwnedEdgePath(value=account.id, match_by="id"),
        match_values=match_values,
        email_match_values=typed.get("email_match_values", []),
        entra_object_id_match_values=typed.get("entra_object_id_match_values", []),
        scoped_exact_match_values=typed.get("scoped_exact_match_values", []),
        incomplete_match_value_fields=[f.value for f in _LINK_FAMILIES]
        if link_unproven
        else [],
        incomplete_reason=CONFLICTING_ACCOUNT_RECORDS
        if link_unproven or (login_unproven and not match_values)
        else None,
        account_state=normalize_okta_account_state(account.status),
        direct_binding=direct,
        source_field=saml_match_source(link.idp_subject_user_name_template)
        if link
        else "profile.login",
        direct_binding_source=LINK_SOURCE if direct else None,
        fields=fields,
    )


def once(lookup: OktaLookup, node: SamlNode) -> SamlNode | None:
    """Return a node the first time its ID is seen, so repeated rows write it once."""
    return node if lookup.first_use(node.id) else None


class _InboundAsset(BaseAsset):
    """Base of the inbound assets. Their lookup is the one of this source."""

    # Typed as in role_assignment.py: OpenHound sets it when it converts a row.
    _lookup: OktaLookup = PrivateAttr()


@app.asset(
    node=NODE_DEFS[NodeKind.ISSUER],
)
class SamlTrustedIssuer(_InboundAsset):
    """Row of an issuer that an inbound IdP trusts. The node is shared."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    entity_id: str

    @property
    def as_node(self) -> SamlNode | None:
        # A blank issuer has no node. The provider row names the omission.
        if not usable(self.entity_id):
            return None
        return once(
            self._lookup,
            issuer_node(
                INBOUND_PRODUCER,
                environment_id(self._lookup),
                IssuerFact(entity_id=self.entity_id),
            ),
        )

    @property
    def edges(self) -> Iterable[Edge]:
        return ()


@app.asset(
    node=NODE_DEFS[NodeKind.ASSERTION_CONSUMER_SERVICE],
)
class SamlServiceProviderAssertionConsumerService(SamlAssertionConsumerService):
    """Row of an ACS route of an inbound IdP. The node is shared."""

    _lookup: OktaLookup = PrivateAttr()

    @property
    def as_node(self) -> SamlNode | None:
        if not (usable(self.acs_url) and usable(self.sp_entity_id)):
            return None
        return once(
            self._lookup,
            acs_node(
                INBOUND_PRODUCER,
                environment_id(self._lookup),
                RouteFact(acs_url=self.acs_url, sp_entity_id=self.sp_entity_id),
            ),
        )

    @property
    def edges(self) -> Iterable[Edge]:
        return ()


@app.asset(
    node=NODE_DEFS[NodeKind.SERVICE_PROVIDER],
    edges=edge_defs(
        NodeKind.SERVICE_PROVIDER, native_kind=nk.IDP, account_kinds=[nk.USER]
    ),
)
class SamlServiceProvider(_InboundAsset):
    """The service provider that an inbound Okta IdP implements.

    This asset writes every edge of the provider: its issuer, its routes, its
    rule and the field that the rule reads, and the accounts. The shared
    issuer and route assets write nodes only.
    """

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
    def _facts(self) -> InboundFacts | None:
        """The facts of the first saved row of the IdP. A repeat writes nothing."""
        first = self._lookup.first_use(f"provider:{self.idp_id}")
        return InboundFacts(self._lookup, self) if first else None

    @property
    def as_node(self) -> SamlNode | None:
        facts = self._facts
        return (
            service_provider_node(INBOUND_PRODUCER, facts.provider) if facts else None
        )

    @property
    def edges(self) -> Iterator[Edge]:
        facts = self._facts
        if facts is None or facts.repeated:
            return
        edges, warnings = service_provider_edges(
            INBOUND_PRODUCER,
            facts.provider,
            native=OktaOwnedEdgePath(value=self.idp_id, match_by="id"),
            trusted_issuer=facts.issuer,
            routes=facts.routes,
        )
        _log_warnings(warnings)
        yield from edges
        yield from facts.account_edges(self._lookup)


@app.asset(
    node=NODE_DEFS[NodeKind.ACCOUNT_RESOLUTION_RULE],
    edges=edge_defs(NodeKind.ACCOUNT_RESOLUTION_RULE, native_kind=nk.IDP),
)
class SamlAccountResolutionRule(_InboundAsset):
    """Row of the account resolution rule of an inbound IdP.

    The provider asset writes the edges of the rule.
    """

    model_config = ConfigDict(populate_by_name=True)

    id: str
    idp_id: str
    idp_name: str
    field_id: str
    expression: str

    @property
    def as_node(self) -> SamlNode | None:
        # A rule that the collector cannot name has no node. The provider row
        # names the omission.
        field = inbound_assertion_field(self.expression)
        if field is None or self._lookup.provider_rows_disagree(self.idp_id):
            return None
        fact = provider_fact(
            self._lookup, self.idp_id, self.idp_name, assertion_field=field
        )
        return once(
            self._lookup,
            account_resolution_rule_node(INBOUND_PRODUCER, fact, fact.rules[0]),
        )

    @property
    def edges(self) -> Iterable[Edge]:
        return ()


@app.asset(
    node=NODE_DEFS[NodeKind.ACCOUNT_RESOLUTION_FIELD],
)
class SamlAccountResolutionField(_InboundAsset):
    """Row of the login field that the rule of an inbound IdP reads."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    idp_id: str
    idp_name: str
    account_field_name: str

    @property
    def as_node(self) -> SamlNode | None:
        # The field belongs to the rule that the provider proves.
        lookup = self._lookup
        expression = lookup.saml_account_resolution_expression(
            saml_account_resolution_rule_id(self.idp_id)
        )
        if (
            expression is None
            or inbound_assertion_field(expression) is None
            or lookup.provider_rows_disagree(self.idp_id)
        ):
            return None
        return once(
            lookup,
            account_resolution_field_node(
                INBOUND_PRODUCER,
                provider_fact(lookup, self.idp_id, self.idp_name),
                self.account_field_name,
            ),
        )

    @property
    def edges(self) -> Iterable[Edge]:
        return ()
