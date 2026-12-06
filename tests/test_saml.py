from dataclasses import asdict, replace
from functools import partial
from itertools import islice
import json
from pathlib import Path
from typing import Any

import duckdb
import pytest

from openhound_okta.lookup import (
    USER_SAML_CONTEXT_CACHE_MAXSIZE,
    InboundLinkProfile,
    InboundSamlAccount,
    InboundSamlEvidence,
    InboundSamlLink,
    InboundSamlProvider,
    OktaLookup,
)
from openhound_okta.kinds import edges as ek
from openhound_okta.kinds import nodes as nk
from openhound_okta.main import app as openhound_app
from openhound_okta.models.application import Application
from openhound_okta.models.application_users import ApplicationUser
from openhound_okta.models.idp import IdentityProvider
from openhound_okta.models.idp_user import IDPUser
from openhound_okta.models.saml import (
    ACCOUNT_RESOLUTION_PROFILE,
    EMAIL_NAME_ID_FORMAT,
    SAML_CONTRACT_VERSION,
    SamlAccountResolutionField,
    SamlAccountResolutionRule,
    SamlAssertionConsumerService,
    SamlClaimMapping,
    SamlFederationProvider,
    SamlIssuer,
    SamlServiceProviderAssertionConsumerService,
    SamlServiceProvider,
    SamlTrustedIssuer,
    normalize_okta_account_state,
    saml_account_resolution_field_row,
    saml_account_resolution_rule_row,
    saml_acs_rows,
    saml_application_match_values,
    saml_claim_mapping_rows,
    saml_federation_provider_row,
    saml_idp_user_match_values,
    saml_issuer_row,
    saml_service_provider_row,
    saml_claim_projection,
    saml_sp_acs_rows,
    saml_trusted_issuer_id,
    saml_trusted_issuer_row,
)
from openhound_saml_producer import NODE_DEFS
from openhound_saml_producer.contract import NodeKind
from openhound_saml_producer.identity import shared_acs_id, shared_issuer_id
from openhound_okta.saml_aws_account_federation import (
    AwsFederationSettings,
    AwsRoleSources,
    AwsUserGroups,
    GroupAssignment,
    GroupRef,
    IncompleteReason,
    plan_group_mapping,
    role_value,
)
from openhound_okta.transforms import (
    aws_role_sources,
    group_filter_matches,
    saml_inbound_accounts,
    saml_inbound_evidence,
)
from openhound_okta.saml_eligibility import SAML_V0_4_CONTRACT_VERSION
from openhound_okta.saml_group_expression import parse_fixed_value, parse_group_tests
from openhound_okta.oin_routes import registry as oin_route_registry
from openhound_okta.oin_routes.contract import (
    CallableRouteProvider,
    SamlRouteEvidence,
    route_resolution,
)
from openhound_okta.oin_routes.declarative import (
    RouteProfile,
    RouteTemplate,
    RouteVariable,
)
from openhound_okta.oin_routes.validators import present_string


TEST_TENANT_DOMAIN = "example.okta.test"


def _application(**overrides) -> Application:
    data = {
        "id": "0oa_saml",
        "orn": "orn:okta:idp:00o:apps:custom_saml:0oa_saml",
        "name": "custom_saml",
        "label": "Custom SAML",
        "status": "ACTIVE",
        "created": "2026-01-01T00:00:00.000Z",
        "lastUpdated": "2026-01-01T00:00:00.000Z",
        "signOnMode": "SAML_2_0",
        "features": [],
        "credentials": {"signing": {}},
        "settings": {
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "ssoAcsUrl": "https://sp.example.test/saml/consume",
                "audience": "https://sp.example.test/saml",
            },
        },
    }
    data.update(overrides)
    return Application.model_validate(data)


class _ApplicationLookup:
    def org_id(self) -> str:
        return "00o_example"

    def has_role_assignments(self, principal_id: str, principal_type: str) -> bool:
        return False

    def application_oauth_scopes(self, app_id: str) -> tuple:
        return ()

    def application_domain_sid(self, app_id: str) -> None:
        return None


def test_application_node_emits_native_idp_id_when_present() -> None:
    app = _application(
        settings={
            "app": {"idpId": "0oa_inbound_idp"},
            "signOn": {},
        }
    )
    app._lookup = _ApplicationLookup()
    app._extras = {"tenant": "example.okta.test"}

    assert asdict(app.as_node)["properties"]["idp_id"] == "0oa_inbound_idp"


def test_application_node_omits_native_idp_id_when_absent() -> None:
    app = _application()
    app._lookup = _ApplicationLookup()
    app._extras = {"tenant": "example.okta.test"}

    assert asdict(app.as_node)["properties"]["idp_id"] is None


def _identity_provider(**overrides) -> IdentityProvider:
    data = {
        "id": "0oa_idp",
        "type": "SAML2",
        "name": "Example inbound SAML",
        "status": "ACTIVE",
        "created": "2026-01-01T00:00:00.000Z",
        "lastUpdated": "2026-01-01T00:00:00.000Z",
        "protocol": {
            "type": "SAML2",
            "endpoints": {
                "sso": {
                    "url": "https://idp.example.test/saml/sso",
                    "binding": "HTTP-POST",
                    "destination": "https://idp.example.test/saml/sso",
                },
                "acs": {
                    "binding": "HTTP-POST",
                    "type": "INSTANCE",
                },
            },
            "credentials": {
                "trust": {
                    "issuer": "https://idp.example.test/saml/issuer",
                    "audience": "http://www.okta.com/0oa_idp",
                }
            },
        },
        "_links": {
            "acs": {
                "href": "https://example.okta.test/sso/saml2/0oa_idp",
                "type": "application/xml",
            }
        },
    }
    data.update(overrides)
    return IdentityProvider.model_validate(data)


def test_identity_provider_node_uses_okta_source_kind() -> None:
    identity_provider = _identity_provider()
    identity_provider._lookup = _ApplicationLookup()
    identity_provider._extras = {"tenant": TEST_TENANT_DOMAIN}

    assert identity_provider.as_node.kinds == [nk.IDP, "Okta"]


def _application_user(**overrides) -> ApplicationUser:
    data = {
        "id": "00u_saml_user",
        "created": "2026-01-01T00:00:00.000Z",
        "profile": {
            "login": "alice@example.test",
            "email": "alice@example.test",
            "firstName": "Alice",
            "lastName": "Example",
        },
        "credentials": {"userName": "alice.saml@example.test"},
        "status": "ACTIVE",
        "app_id": "0oa_saml",
        "app_features": [],
        "app_name": "custom_saml",
        "app_label": "Custom SAML",
        "app_sign_on_mode": "SAML_2_0",
        "app_user_name_template": "${source.login}",
    }
    data.update(overrides)
    return ApplicationUser.model_validate(data)


def _idp_user(**overrides) -> IDPUser:
    data = {
        "id": "00u_okta_user",
        "externalId": "external-user-id",
        "created": "2026-01-01T00:00:00.000Z",
        "profile": {
            "email": "alice@example.test",
            "firstName": "Alice",
            "lastName": "Example",
            "subjectNameId": "alice",
            "subjectNameQualifier": "example.test",
        },
        "idp_id": "0oa_idp",
        "idp_type": "SAML2",
        "idp_protocol_type": "SAML2",
        "idp_name": "Example inbound SAML",
        "idp_status": "ACTIVE",
        "idp_subject_user_name_template": "idpuser.subjectNameId",
    }
    data.update(overrides)
    user = IDPUser.model_validate(data)
    user._lookup = _SamlLookup()
    return user


def _automatic_username_policy(template: str = "idpuser.email") -> dict:
    return {
        "accountLink": {"action": "AUTO", "filter": None},
        "subject": {
            "userNameTemplate": {"template": template},
            "filter": "",
            "matchType": "USERNAME",
            "matchAttribute": None,
        },
        "transformedUsernameMatchingEnabled": False,
    }


class _SamlLookup:
    def __init__(
        self,
        accounts=(),
        status: str | None = None,
        source_profile: dict | None = None,
        claim_mappings: tuple[dict, ...] = (),
    ):
        self.accounts = accounts
        self.status = status
        self.source_profile = source_profile
        self.claim_mappings = claim_mappings
        self.user_saml_context_calls = 0
        self.user_status_calls = 0
        self.user_profile_calls = 0
        self.inbound_evidence = {}

    def include_inbound_provider(self, idp_id: str) -> bool:
        return True

    def org_id(self) -> str:
        return "00o_example"

    def add_inbound_idp(self, idp: IdentityProvider) -> None:
        issuer = saml_trusted_issuer_row(idp, TEST_TENANT_DOMAIN)
        rule = saml_account_resolution_rule_row(idp)
        row = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)
        assert row is not None
        self.inbound_evidence[idp.id] = InboundSamlEvidence(
            issuer["entity_id"] if issuer else None,
            rule["expression"] if rule else None,
            tuple(json.dumps(route) for route in saml_sp_acs_rows(idp)),
            rule_field_proven=rule is not None,
            provider=InboundSamlProvider(
                name=row["idp_name"],
                idp_type=row["idp_type"],
                idp_status=row["idp_status"],
                entity_id=row["sp_entity_id"],
                enabled=row["enabled"],
                issuer_expected=bool(row["issuer_id"]),
                rule_expected=bool(row["account_resolution_rule_id"]),
                route_ids=frozenset(row["acs_ids"]),
                diagnostics=tuple(row["account_resolution_diagnostics"]),
            ),
        )

    def inbound_saml_evidence(self, idp_id: str):
        return self.inbound_evidence[idp_id]

    def iter_user_saml_accounts(self, idp_id: str, *, include_rule_accounts: bool):
        for values in self.accounts:
            account = (
                values
                if isinstance(values, InboundSamlAccount)
                else InboundSamlAccount(*values)
            )
            if include_rule_accounts or account.has_native_link:
                yield account

    def user_status(self, user_id: str) -> str | None:
        assert user_id in {"00u_okta_user", "00u_saml_user"}
        self.user_status_calls += 1
        return self.status

    def user_profile(self, user_id: str) -> dict | None:
        assert user_id == "00u_saml_user"
        self.user_profile_calls += 1
        return self.source_profile

    def user_saml_context(self, user_id: str) -> tuple[str | None, dict | None] | None:
        assert user_id == "00u_saml_user"
        self.user_saml_context_calls += 1
        return self.status, self.source_profile

    def saml_claim_mappings(self, app_id: str) -> tuple[dict, ...]:
        assert app_id == "0oa_saml"
        return self.claim_mappings


def _inbound_provider(idp: IdentityProvider, lookup: _SamlLookup | None = None):
    row = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)
    assert row is not None
    asset = SamlServiceProvider.model_validate(row)
    asset._lookup = lookup or _SamlLookup()
    asset._lookup.add_inbound_idp(idp)
    return asset


def _account_from_link(
    user: IDPUser,
    status: str | None = "ACTIVE",
    login: str | None = None,
) -> InboundSamlAccount:
    profile = user.profile
    assert profile is not None
    link = InboundSamlLink(
        user.external_id,
        user.external_id,
        int(user.external_id is not None),
        False,
        user.idp_url,
        user.idp_subject_user_name_template,
        InboundLinkProfile(
            profile.email,
            profile.subject_name_id,
            profile.subject_name_qualifier,
            profile.ms_object_identifier,
        ),
    )
    return InboundSamlAccount(user.id, status, login, link=link, has_native_link=True)


def _claim_mapping(index: int, **overrides) -> dict:
    row = {
        "id": f"okta:saml:claim-mapping:0oa_saml:{index}",
        "app_id": "0oa_saml",
        "claim_name": "NameID",
        "mapping_type": "name_id",
        "claim_type": "name_id",
        "source_property": "source.login",
        "expression": "${source.login}",
        "format": "urn:oasis:names:tc:SAML:1.0:nameid-format:unspecified",
        "name_format": None,
    }
    row.update(overrides)
    return row


def test_saved_inbound_rows_join_without_new_collection_fields() -> None:
    """Old captures retain their issuer, rule, and route during preprocessing."""
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    connection.execute(
        "CREATE TABLE okta.saml_service_providers (idp_id VARCHAR, issuer_id VARCHAR, account_resolution_rule_id VARCHAR)"
    )
    connection.execute(
        "INSERT INTO okta.saml_service_providers VALUES ('idp', 'issuer', 'rule')"
    )
    connection.execute(
        "CREATE TABLE okta.saml_trusted_issuers (id VARCHAR, entity_id VARCHAR)"
    )
    connection.execute(
        "INSERT INTO okta.saml_trusted_issuers VALUES ('issuer', 'urn:issuer')"
    )
    connection.execute(
        "CREATE TABLE okta.saml_account_resolution_rules (id VARCHAR, expression VARCHAR)"
    )
    connection.execute(
        "INSERT INTO okta.saml_account_resolution_rules VALUES ('rule', 'old expression')"
    )
    connection.execute(
        "CREATE TABLE okta.saml_sp_assertion_consumer_services (id VARCHAR, app_id VARCHAR, acs_url VARCHAR, sp_entity_id VARCHAR)"
    )
    connection.execute(
        "INSERT INTO okta.saml_sp_assertion_consumer_services VALUES ('route', 'idp', 'https://example.test/acs', 'urn:sp')"
    )

    saml_inbound_evidence(connection)
    evidence = OktaLookup(connection).inbound_saml_evidence("idp")

    assert evidence.issuer == "urn:issuer"
    assert evidence.rule_expression == "old expression"
    assert json.loads(evidence.routes[0])["id"] == "route"


def test_saml_lookup_reads_source_profile_and_ordered_claim_mappings() -> None:
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    connection.execute(
        "CREATE TABLE okta.users (id VARCHAR, status VARCHAR, profile JSON)"
    )
    connection.execute(
        "INSERT INTO okta.users VALUES (?, ?, ?)",
        ["00u_saml_user", "ACTIVE", '{"login":"Alice.Login","custom":"C-1"}'],
    )
    connection.execute(
        """
        CREATE TABLE okta.identity_provider_users (
            id VARCHAR,
            idp_id VARCHAR
        )
        """
    )
    connection.executemany(
        "INSERT INTO okta.identity_provider_users VALUES (?, ?)",
        [
            ("00u_direct_b", "0oa_idp"),
            ("00u_direct_a", "0oa_idp"),
            ("00u_other_idp", "0oa_other"),
        ],
    )
    connection.execute(
        """
        CREATE TABLE okta.saml_claim_mappings (
            id VARCHAR,
            app_id VARCHAR,
            claim_name VARCHAR,
            mapping_type VARCHAR,
            mapping_origin VARCHAR,
            claim_type VARCHAR,
            source_property VARCHAR,
            expression VARCHAR,
            name_id_format VARCHAR,
            format VARCHAR,
            name_format VARCHAR
        )
        """
    )
    for index in (10, 2):
        connection.execute(
            """
            INSERT INTO okta.saml_claim_mappings
            VALUES (?, '0oa_saml', 'claim', 'attribute', 'attribute_statement',
                    'attribute', 'user.custom', 'user.custom', NULL, NULL, NULL)
            """,
            [f"okta:saml:claim-mapping:0oa_saml:{index}"],
        )

    lookup = OktaLookup(connection)

    assert lookup.user_profile("00u_saml_user") == {
        "login": "Alice.Login",
        "custom": "C-1",
    }
    assert lookup.user_saml_context("00u_saml_user") == (
        "ACTIVE",
        {"login": "Alice.Login", "custom": "C-1"},
    )
    assert [row["id"] for row in lookup.saml_claim_mappings("0oa_saml")] == [
        "okta:saml:claim-mapping:0oa_saml:2",
        "okta:saml:claim-mapping:0oa_saml:10",
    ]

    missing_mapping_connection = duckdb.connect(":memory:")
    missing_mapping_connection.execute("CREATE SCHEMA okta")
    missing_mapping_lookup = OktaLookup(missing_mapping_connection)
    assert missing_mapping_lookup.user_status("00u_saml_user") is None
    assert missing_mapping_lookup.user_profile("00u_saml_user") is None
    assert missing_mapping_lookup.user_saml_context("00u_saml_user") is None
    assert missing_mapping_lookup.saml_claim_mappings("0oa_saml") == ()

    missing_column_connection = duckdb.connect(":memory:")
    missing_column_connection.execute("CREATE SCHEMA okta")
    missing_column_connection.execute("CREATE TABLE okta.users (id VARCHAR)")
    missing_column_lookup = OktaLookup(missing_column_connection)
    assert missing_column_lookup.user_saml_context("00u_saml_user") is None
    connection.close()
    missing_mapping_connection.close()
    missing_column_connection.close()


class _CountingConnection:
    def __init__(self, connection: duckdb.DuckDBPyConnection):
        self.connection = connection
        self.user_context_statements = 0
        self.user_status_statements = 0

    def execute(self, query, parameters=None):
        normalized = " ".join(query.split()).lower()
        if "select status, profile" in normalized and ".users" in normalized:
            self.user_context_statements += 1
        elif "select status from" in normalized and ".users" in normalized:
            self.user_status_statements += 1
        if parameters is None:
            self.connection.execute(query)
        else:
            self.connection.execute(query, parameters)
        return self

    def fetchone(self):
        return self.connection.fetchone()


def test_saml_context_lookup_is_bounded_and_executes_once_per_cache_miss() -> None:
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    connection.execute(
        "CREATE TABLE okta.users (id VARCHAR, status VARCHAR, profile JSON)"
    )
    connection.execute(
        "INSERT INTO okta.users VALUES (?, ?, ?)",
        ["00u_saml_user", "ACTIVE", '{"login":"Alice.Login"}'],
    )
    counting_connection = _CountingConnection(connection)
    lookup = OktaLookup(counting_connection)
    lookup.user_status.cache_clear()

    assert lookup.user_status("00u_saml_user") == "ACTIVE"
    assert counting_connection.user_status_statements == 1
    assert counting_connection.user_context_statements == 0

    expected = ("ACTIVE", {"login": "Alice.Login"})
    assert lookup.user_saml_context("00u_saml_user") == expected
    assert lookup.user_saml_context("00u_saml_user") == expected
    assert counting_connection.user_context_statements == 1
    assert lookup._user_saml_context_cache == {"00u_saml_user": expected}

    assert lookup.user_saml_context("missing-user") is None
    assert lookup.user_saml_context("missing-user") is None
    assert counting_connection.user_context_statements == 3
    assert "missing-user" not in lookup._user_saml_context_cache

    connection.executemany(
        "INSERT INTO okta.users VALUES (?, 'ACTIVE', '{}')",
        [(f"user-{index}",) for index in range(USER_SAML_CONTEXT_CACHE_MAXSIZE)],
    )
    for index in range(USER_SAML_CONTEXT_CACHE_MAXSIZE):
        assert lookup.user_saml_context(f"user-{index}") == ("ACTIVE", {})
    assert len(lookup._user_saml_context_cache) == USER_SAML_CONTEXT_CACHE_MAXSIZE
    assert "00u_saml_user" not in lookup._user_saml_context_cache

    lookup.user_status.cache_clear()
    connection.close()


def test_saml_context_lookup_retains_status_for_unusable_profiles() -> None:
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    connection.execute(
        "CREATE TABLE okta.users (id VARCHAR, status VARCHAR, profile VARCHAR)"
    )
    connection.executemany(
        "INSERT INTO okta.users VALUES (?, 'ACTIVE', ?)",
        [
            ("malformed", "not-json"),
            ("non-object", "[]"),
            ("missing", None),
        ],
    )
    lookup = OktaLookup(connection)

    assert lookup.user_saml_context("malformed") == ("ACTIVE", None)
    assert lookup.user_saml_context("non-object") == ("ACTIVE", None)
    assert lookup.user_saml_context("missing") == ("ACTIVE", None)
    assert lookup.user_saml_context("unknown") is None

    connection.close()


def test_application_user_prefers_combined_saml_context_lookup() -> None:
    class CombinedContextLookup(_SamlLookup):
        def __getattribute__(self, name: str):
            if name in {"user_status", "user_profile"}:
                raise AssertionError("legacy context capability must not be evaluated")
            return super().__getattribute__(name)

    app_user = _application_user(app_status="ACTIVE")
    lookup = CombinedContextLookup(
        status="ACTIVE",
        source_profile={"login": "Alice.Login"},
        claim_mappings=(_claim_mapping(0),),
    )
    app_user._lookup = lookup

    assert any(edge.kind == ek.SAML_ELIGIBLE_FOR for edge in app_user.edges)
    assert lookup.user_saml_context_calls == 1
    assert lookup.user_status_calls == 0
    assert lookup.user_profile_calls == 0


def test_application_user_does_not_fall_back_when_combined_context_is_missing() -> None:
    class MissingCombinedContextLookup(_SamlLookup):
        def user_saml_context(
            self, user_id: str
        ) -> tuple[str | None, dict | None] | None:
            assert user_id == "00u_saml_user"
            self.user_saml_context_calls += 1
            return None

    app_user = _application_user(app_status="ACTIVE")
    lookup = MissingCombinedContextLookup(
        status="ACTIVE",
        source_profile={"login": "must-not-be-used"},
        claim_mappings=(_claim_mapping(0),),
    )
    app_user._lookup = lookup

    eligible = next(
        edge for edge in app_user.edges if edge.kind == ek.SAML_ELIGIBLE_FOR
    )
    assert eligible.properties.match_values == []
    assert eligible.properties.source_properties == []
    assert lookup.user_saml_context_calls == 1
    assert lookup.user_status_calls == 0
    assert lookup.user_profile_calls == 0


def test_application_user_supports_legacy_saml_context_lookup() -> None:
    class LegacyLookup:
        def __init__(self):
            self.user_status_calls = 0
            self.user_profile_calls = 0

        def user_status(self, user_id: str) -> str:
            assert user_id == "00u_saml_user"
            self.user_status_calls += 1
            return "ACTIVE"

        def user_profile(self, user_id: str) -> dict:
            assert user_id == "00u_saml_user"
            self.user_profile_calls += 1
            return {"login": "Alice.Login"}

        def saml_claim_mappings(self, app_id: str) -> tuple[dict, ...]:
            assert app_id == "0oa_saml"
            return (_claim_mapping(0),)

    app_user = _application_user(app_status="ACTIVE")
    lookup = LegacyLookup()
    app_user._lookup = lookup

    assert any(edge.kind == ek.SAML_ELIGIBLE_FOR for edge in app_user.edges)
    assert lookup.user_status_calls == 1
    assert lookup.user_profile_calls == 1


def test_saml_account_iterators_keep_independent_results_across_fetch_batches() -> None:
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    connection.execute(
        "CREATE TABLE okta.users (id VARCHAR, status VARCHAR, profile JSON)"
    )
    connection.executemany(
        "INSERT INTO okta.users VALUES (?, 'ACTIVE', ?)",
        [
            (
                f"00u{index:04d}",
                json.dumps({"login": f"user{index:04d}@example.test"}),
            )
            for index in range(1501)
        ],
    )
    saml_inbound_accounts(connection)
    lookup = OktaLookup(connection)

    first_accounts = lookup.iter_user_saml_accounts("idp", include_rule_accounts=True)
    first_batch = list(islice(first_accounts, 1000))
    second_accounts = list(
        lookup.iter_user_saml_accounts("idp", include_rule_accounts=True)
    )
    first_remainder = list(first_accounts)

    assert len(first_batch) == 1000
    assert len(first_remainder) == 501
    assert len(second_accounts) == 1501
    assert first_batch[0][0] == second_accounts[0][0] == "00u0000"
    assert first_remainder[-1][0] == second_accounts[-1][0] == "00u1500"


def test_inbound_rule_accounts_emit_one_edge_set_for_identical_evidence(caplog) -> None:
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    connection.execute(
        "CREATE TABLE okta.users (id VARCHAR, status VARCHAR, profile JSON)"
    )
    connection.executemany(
        "INSERT INTO okta.users VALUES (?, ?, ?)",
        [
            ("00u_same", "ACTIVE", '{"login":"alice@example.test", "other":"a"}'),
            ("00u_same", "ACTIVE", '{"login":" alice@example.test ", "other":"b"}'),
            ("00u_other", "SUSPENDED", '{"login":"bob@example.test"}'),
        ],
    )
    saml_inbound_accounts(connection)
    lookup = _SamlLookup()
    lookup.iter_user_saml_accounts = OktaLookup(connection).iter_user_saml_accounts
    provider = _inbound_provider(
        _identity_provider(policy=_automatic_username_policy()), lookup
    )

    edges = list(provider.edges)
    accounts = [edge for edge in edges if edge.kind == ek.SAML_HAS_ACCOUNT]
    values = [
        edge for edge in edges if edge.kind == ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE
    ]

    assert [edge.end.value for edge in accounts] == ["00U_OTHER", "00U_SAME"]
    assert [edge.start.value for edge in values] == ["00U_OTHER", "00U_SAME"]
    assert [edge.properties.canonical_match_values for edge in values] == [
        ["bob@example.test"],
        ["alice@example.test"],
    ]
    connection.execute(
        "INSERT INTO okta.users VALUES (?, ?, ?)",
        ["00u_same", "ACTIVE", '{"login":"different@example.test"}'],
    )
    saml_inbound_accounts(connection)
    conflicting = list(provider.edges)
    account = next(
        edge
        for edge in conflicting
        if edge.kind == ek.SAML_HAS_ACCOUNT and edge.end.value == "00U_SAME"
    )
    value = next(
        edge
        for edge in conflicting
        if edge.kind == ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE
        and edge.start.value == "00U_SAME"
    )
    assert account.properties.match_values == []
    assert account.properties.okta_incomplete_reason == "conflicting_account_records"
    assert account.properties.direct_binding is False
    assert (
        value.properties.match_values == value.properties.canonical_match_values == []
    )
    assert value.properties.incomplete is True

    assert (
        caplog.text.count("conflicting_account_records for 00u_same: profile.login")
        == 1
    )
    assert "different@example.test" not in caplog.text


def test_inbound_link_conflict_with_rule_login_conflict_keeps_one_marked_account(
    caplog,
):
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    connection.execute(
        "CREATE TABLE okta.users (id VARCHAR, status VARCHAR, profile JSON)"
    )
    connection.executemany(
        "INSERT INTO okta.users VALUES (?, 'ACTIVE', ?)",
        [
            ("00u_conflict", '{"login":"alice@example.test"}'),
            ("00u_conflict", '{"login":"withheld@example.test"}'),
            ("00u_agreed", '{"login":"bob@example.test"}'),
            ("00u_invalid", '{"login":"invalid@example.test"}'),
        ],
    )
    connection.execute("""
        CREATE TABLE okta.identity_provider_users (
            id VARCHAR, idp_id VARCHAR, idp_type VARCHAR, idp_protocol_type VARCHAR,
            external_id VARCHAR, idp_subject_user_name_template VARCHAR, profile JSON
        )
    """)
    connection.executemany(
        "INSERT INTO okta.identity_provider_users VALUES (?, '0oa_idp', 'SAML2', ?, ?, 'idpuser.email', ?)",
        [
            ("00u_conflict", "SAML2", "withheld-one", '{"email":"alice@example.test"}'),
            ("00u_conflict", "SAML2", "withheld-two", '{"email":"alice@example.test"}'),
            ("00u_agreed", "SAML2", "known-link", '{"email":"bob@example.test"}'),
            ("00u_agreed", "SAML2", "known-link", '{"email":" bob@example.test "}'),
            ("00u_invalid", None, "unsupported-link", "{}"),
        ],
    )
    saml_inbound_accounts(connection)
    lookup = _SamlLookup()
    lookup.iter_user_saml_accounts = OktaLookup(connection).iter_user_saml_accounts
    provider = _inbound_provider(
        _identity_provider(policy=_automatic_username_policy()), lookup
    )

    edges = list(provider.edges)
    accounts = [edge for edge in edges if edge.kind == ek.SAML_HAS_ACCOUNT]
    assert [edge.end.value for edge in accounts] == ["00U_AGREED", "00U_CONFLICT"]
    agreed, conflict = [edge.properties for edge in accounts]
    assert agreed.direct_binding is True
    assert agreed.scoped_exact_match_values == ["known-link"]
    assert conflict.direct_binding is False
    assert conflict.incomplete_match_value_fields == ["scoped_exact_match_values"]
    assert conflict.okta_incomplete_reason == "conflicting_account_records"
    assert (
        conflict.email_match_values == conflict.match_values == ["alice@example.test"]
    )
    assert conflict.scoped_exact_match_values == []
    values = {
        edge.start.value: edge.properties
        for edge in edges
        if edge.kind == ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE
    }
    assert values["00U_CONFLICT"].incomplete is True
    assert values["00U_CONFLICT"].match_values == []
    assert values["00U_INVALID"].match_values == ["invalid@example.test"]
    assert (
        caplog.text.count(
            "conflicting_account_records for 00u_conflict: profile.login, externalId"
        )
        == 1
    )
    assert "withheld" not in caplog.text


def test_inbound_external_id_conflict_without_a_typed_family(caplog):
    email = "known-email@example.test"
    object_id = "10ce139c-c176-470e-98b7-a2467ed97576"
    user = _idp_user(
        profile={"email": email, "msObjectIdentifier": object_id},
        idp_url="https://login.microsoftonline.com/example/saml2",
        idp_subject_user_name_template="idpuser.email",
    )
    row = _account_from_link(user, login=email)
    assert row.link is not None
    link = row.link._replace(
        external_id=object_id,
        last_external_id=email,
        external_value_count=2,
        external_id_conflicts=True,
    )
    provider = _inbound_provider(
        _identity_provider(policy=_automatic_username_policy()),
        _SamlLookup(accounts=(row._replace(link=link),)),
    )

    edges = list(provider.edges)
    account = next(
        edge.properties for edge in edges if edge.kind == ek.SAML_HAS_ACCOUNT
    )
    assert account.match_values == account.email_match_values == []
    assert (
        account.entra_object_id_match_values
        == account.incomplete_match_value_fields
        == []
    )
    assert account.direct_binding is False
    assert account.okta_incomplete_reason == "conflicting_account_records"
    assert "externalId evidence and direct binding were omitted" in caplog.text
    assert email not in caplog.text and object_id not in caplog.text
    value = next(
        edge.properties
        for edge in edges
        if edge.kind == ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE
    )
    assert value.match_values == [email]


def test_saml_provider_is_emitted_when_route_metadata_is_partial():
    app = _application(settings={"app": {}, "signOn": {}})

    row = saml_federation_provider_row(app)

    assert row is not None
    assert row["id"] == "okta:saml:provider:0oa_saml"
    assert row["issuer_id"] is None
    assert row["acs_ids"] == []

    edge_kinds = [
        edge.kind for edge in SamlFederationProvider.model_validate(row).edges
    ]
    assert edge_kinds == [ek.SAML_IMPLEMENTS]


def test_saml_provider_links_only_to_resolved_route_nodes():
    app = _application()

    provider = saml_federation_provider_row(app)
    issuer = saml_issuer_row(app)
    acs_rows = saml_acs_rows(app)

    assert provider is not None
    assert issuer is not None
    assert provider["issuer_id"] == issuer["id"]
    assert provider["acs_ids"] == [acs_rows[0]["id"]]

    edge_kinds = [
        edge.kind for edge in SamlFederationProvider.model_validate(provider).edges
    ]
    assert edge_kinds == [
        ek.SAML_IMPLEMENTS,
        ek.SAML_ISSUES_AS,
        ek.SAML_ISSUES_ASSERTIONS_TO,
    ]


def test_saml_issuer_prefers_runtime_metadata_over_configured_template():
    app = _application(
        settings={
            "app": {},
            "signOn": {"idpIssuer": "http://www.okta.com/${org.externalKey}"},
        },
        saml_metadata_entity_id="http://www.okta.com/exk_runtime",
    )

    issuer = saml_issuer_row(app)
    provider = saml_federation_provider_row(app)

    assert issuer is not None
    assert issuer["entity_id"] == "http://www.okta.com/exk_runtime"
    assert provider is not None
    assert provider["issuer_resolution_diagnostics"] == [
        "configured_issuer_superseded_by_metadata"
    ]


def test_saml_issuer_accepts_matching_concrete_evidence():
    app = _application(
        settings={
            "app": {},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_runtime"},
        },
        saml_metadata_entity_id="http://www.okta.com/exk_runtime",
    )

    issuer = saml_issuer_row(app)
    provider = saml_federation_provider_row(app)

    assert issuer is not None
    assert issuer["entity_id"] == "http://www.okta.com/exk_runtime"
    assert provider is not None
    assert provider["issuer_id"] == issuer["id"]
    assert provider["issuer_resolution_diagnostics"] == []


def test_saml_issuer_omits_conflicting_concrete_evidence():
    app = _application(
        settings={
            "app": {},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_configured"},
        },
        saml_metadata_entity_id="http://www.okta.com/exk_metadata",
    )

    provider = saml_federation_provider_row(app)

    assert saml_issuer_row(app) is None
    assert provider is not None
    assert provider["issuer_id"] is None
    assert provider["issuer_resolution_diagnostics"] == [
        "conflicting_concrete_issuer_evidence"
    ]
    assert ek.SAML_ISSUES_AS not in [
        edge.kind for edge in SamlFederationProvider.model_validate(provider).edges
    ]


def test_saml_issuer_node_uses_resolved_entity_id_for_display_values():
    row = saml_issuer_row(
        _application(
            settings={
                "app": {},
                "signOn": {"idpIssuer": "http://www.okta.com/${org.externalKey}"},
            },
            saml_metadata_entity_id="http://www.okta.com/exk_runtime",
        )
    )
    issuer = SamlIssuer.model_validate(row)
    issuer._lookup = _ApplicationLookup()
    issuer._extras = {"tenant": "example.okta.test"}

    properties = issuer.as_node.properties

    assert properties.entity_id == "http://www.okta.com/exk_runtime"
    assert properties.name == "HTTP://WWW.OKTA.COM/EXK_RUNTIME"
    assert properties.displayname == "http://www.okta.com/exk_runtime"
    assert issuer.as_node.kinds == [nk.SAML_ISSUER, "SAML"]


def test_saml_issuer_uses_concrete_configured_value_without_metadata():
    app = _application(
        settings={
            "app": {},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_configured"},
        }
    )

    issuer = saml_issuer_row(app)

    assert issuer is not None
    assert issuer["entity_id"] == "http://www.okta.com/exk_configured"


def test_saml_issuer_omits_unresolved_expression_without_metadata():
    app = _application(
        settings={
            "app": {},
            "signOn": {"idpIssuer": "http://www.okta.com/${org.externalKey}"},
        }
    )

    provider = saml_federation_provider_row(app)

    assert saml_issuer_row(app) is None
    assert provider is not None
    assert provider["issuer_id"] is None
    assert provider["issuer_resolution_diagnostics"] == [
        "unresolved_idp_issuer_expression"
    ]


def test_saml_issuer_uses_metadata_without_sign_on_settings():
    app = _application(
        settings={"app": {}},
        saml_metadata_entity_id="http://www.okta.com/exk_runtime",
    )

    issuer = saml_issuer_row(app)

    assert issuer is not None
    assert issuer["entity_id"] == "http://www.okta.com/exk_runtime"


def test_saml_provider_reports_missing_issuer_evidence():
    provider = saml_federation_provider_row(
        _application(settings={"app": {}, "signOn": {}})
    )

    assert provider is not None
    assert provider["issuer_id"] is None
    assert provider["issuer_resolution_diagnostics"] == ["missing_issuer_evidence"]


def test_inbound_and_outbound_route_assets_have_distinct_conversion_names():
    assert SamlIssuer.__name__ != SamlTrustedIssuer.__name__
    assert (
        SamlAssertionConsumerService.__name__
        != SamlServiceProviderAssertionConsumerService.__name__
    )


def test_saml_trusted_issuer_registers_its_emitted_properties():
    trusted_issuer_node = next(
        node for node in openhound_app.nodes if node is NODE_DEFS[NodeKind.ISSUER]
    )
    trusted_issuer = SamlTrustedIssuer.model_validate(
        {
            "id": "okta:saml:trusted-issuer:example",
            "entity_id": "https://idp.example.test/saml/issuer",
        }
    )
    trusted_issuer._lookup = _ApplicationLookup()
    trusted_issuer._extras = {"tenant": "example.okta.test"}

    assert type(trusted_issuer.as_node.properties) is trusted_issuer_node.properties


def test_saml_provider_emits_claim_mapping_explanation():
    app = _application(
        credentials={
            "signing": {},
            "userNameTemplate": {"template": "${source.login}"},
        },
        settings={
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "ssoAcsUrl": "https://sp.example.test/saml/consume",
                "audience": "https://sp.example.test/saml",
                "subjectNameIdTemplate": "${source.login}",
                "subjectNameIdFormat": (
                    "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
                ),
                "configuredAttributeStatements": [
                    {"name": "email", "value": "user.email"},
                ],
            },
        },
    )

    provider = saml_federation_provider_row(app)
    rows = saml_claim_mapping_rows(app)

    assert provider is not None
    assert provider["claim_mapping_ids"] == [
        "okta:saml:claim-mapping:0oa_saml:0",
        "okta:saml:claim-mapping:0oa_saml:1",
    ]
    assert rows[0]["claim_name"] == "NameID"
    assert rows[0]["claim_type"] == "name_id"
    assert rows[0]["format"] == (
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
    )
    assert rows[0]["format_was_omitted"] is False
    assert rows[0]["source_property"] == "source.login"
    assert rows[1]["claim_name"] == "email"
    assert rows[1]["claim_type"] == "attribute"
    assert rows[1]["source_property"] == "user.email"
    assert rows[1]["name_format"] == (
        "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"
    )
    assert rows[1]["name_format_was_omitted"] is True
    assert rows[1]["expression"] == "user.email"

    edge_kinds = [
        edge.kind for edge in SamlFederationProvider.model_validate(provider).edges
    ]
    assert edge_kinds == [
        ek.SAML_IMPLEMENTS,
        ek.SAML_ISSUES_AS,
        ek.SAML_ISSUES_ASSERTIONS_TO,
        ek.SAML_HAS_CLAIM_MAPPING,
        ek.SAML_HAS_CLAIM_MAPPING,
    ]
    assert SamlClaimMapping.model_validate(rows[0]).claim_name == "NameID"


def test_saml_claim_mapping_uses_typed_application_username_template():
    app = _application(
        credentials={
            "signing": {},
            "userNameTemplate": {"template": "${source.login}"},
        },
        settings={
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "ssoAcsUrl": "https://sp.example.test/saml/consume",
                "audience": "https://sp.example.test/saml",
            },
        },
    )

    rows = saml_claim_mapping_rows(app)

    assert rows[0]["claim_name"] == "NameID"
    assert rows[0]["expression"] == "${source.login}"
    assert rows[0]["source_property"] == "source.login"


def test_group_claim_mapping_keeps_raw_statement_without_fake_source_property():
    app = _application(
        credentials={"signing": {}},
        settings={
            "app": {},
            "signOn": {
                "configuredAttributeStatements": [
                    {
                        "name": "http://schemas.xmlsoap.org/claims/Group",
                        "type": "GROUP",
                        "filterType": None,
                        "filterValue": None,
                    }
                ]
            },
        },
    )

    rows = saml_claim_mapping_rows(app)

    assert len(rows) == 1
    assert rows[0]["source_property"] is None
    assert rows[0]["expression"].startswith("{")


def test_claim_mapping_accepts_pre_v03_rows_without_claim_type():
    claim = SamlClaimMapping.model_validate(
        {
            "id": "okta:saml:claim-mapping:0oa_saml:0",
            "app_id": "0oa_saml",
            "app_name": "custom_saml",
            "app_label": "Custom SAML",
            "claim_name": "NameID",
            "mapping_type": "name_id",
            "source_property": "source.login",
            "expression": "${source.login}",
        }
    )

    assert claim.claim_type == "name_id"


def test_shadow_claim_mapping_declares_only_an_exact_native_projection():
    claim = SamlClaimMapping.model_validate(
        {
            "id": "okta:saml:claim-mapping:0oa_saml:0",
            "app_id": "0oa_saml",
            "app_name": "custom_saml",
            "app_label": "Custom SAML",
            "claim_name": "NameID",
            "mapping_type": "name_id",
            "claim_type": "name_id",
            "source_property": "source.login",
            "expression": "${source.login}",
            "format": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        }
    )
    claim._lookup = _ApplicationLookup()
    claim._extras = {
        "tenant": "example.okta.test",
        "saml_group_eligibility_mode": "shadow",
    }

    properties = asdict(claim.as_node.properties)

    assert properties["schema_contract_version"] == SAML_V0_4_CONTRACT_VERSION
    assert properties["principal_value_projection_profile"] == (
        "openhound_okta_principal_property_v1"
    )
    assert properties["principal_value_source_type"] == "native_principal_property"
    assert properties["projection_source"] == "source.login"
    assert properties["principal_node_property"] == "login"
    assert properties["projection_predicate"] == "email_address_nameid"
    assert properties["projected_match_value_field"] == "email_match_values"
    assert properties["projection_normalization_profile"] == "email_v1"
    assert properties["projection_scope"] == "provider_mapping"
    assert properties["projection_complete"] is True

    claim._extras["saml_group_eligibility_mode"] = "expanded"
    expanded_properties = asdict(claim.as_node.properties)

    assert expanded_properties["schema_contract_version"] == SAML_CONTRACT_VERSION
    assert expanded_properties["principal_value_projection_profile"] is None
    assert expanded_properties["projection_complete"] is None


@pytest.mark.parametrize(
    ("source_property", "expression"),
    [
        ("appuser.userName", "appuser.userName"),
        ("source.login", "String.toLowerCase(source.login)"),
        ("source.login", "user.login"),
    ],
)
def test_claim_projection_rejects_unapproved_or_ambiguous_sources(
    source_property, expression
):
    assert (
        saml_claim_projection(
            source_property=source_property,
            expression=expression,
            claim_type="name_id",
            name_id_format=EMAIL_NAME_ID_FORMAT,
        )
        is None
    )


def test_saml_acs_rows_dedup_exact_repeated_route():
    app = _application(
        settings={
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "ssoAcsUrl": "https://sp.example.test/saml/consume",
                "audience": "https://sp.example.test/saml",
                "acsEndpoints": [
                    {
                        "url": "https://sp.example.test/saml/consume",
                        "index": 0,
                        "isDefault": True,
                    },
                    {
                        "url": "https://sp.example.test/saml/consume/alternate",
                        "index": 5,
                        "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
                    },
                ],
            },
        },
    )

    rows = saml_acs_rows(app)

    assert [row["acs_url"] for row in rows] == [
        "https://sp.example.test/saml/consume",
        "https://sp.example.test/saml/consume/alternate",
    ]
    assert [row["id"] for row in rows] == [
        "okta:saml:acs:0oa_saml:0",
        "okta:saml:acs:0oa_saml:5",
    ]


def test_github_emu_oin_route_uses_enterprise_slug_contract():
    app = _application(
        name="githubenterprisemanageduser",
        settings={
            "app": {"enterpriseName": "k-nexus-global"},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
            },
        },
    )

    rows = saml_acs_rows(app)

    assert rows == [
        {
            "id": "okta:saml:acs:0oa_saml:0",
            "app_id": "0oa_saml",
            "app_name": "githubenterprisemanageduser",
            "app_label": "Custom SAML",
            "source_object_kind": "Okta_Application",
            "acs_url": "https://github.com/enterprises/k-nexus-global/saml/consume",
            "sp_entity_id": "https://github.com/enterprises/k-nexus-global",
            "index": 0,
            "binding": None,
            "is_default": True,
            "source_technology": "okta",
            "provider_family": "okta",
            "target_product_family": "github_enterprise",
            "route_source": "settings.app+documented_github_route",
            "extraction_mode": "allowlisted_deterministic_route",
            "acs_source_field": "settings.app.enterpriseName",
            "sp_entity_source_field": "settings.app.enterpriseName",
            "route_conflicts": [],
        }
    ]


def test_generic_saml_route_records_explicit_field_provenance():
    rows = saml_acs_rows(_application())

    assert len(rows) == 1
    assert rows[0]["route_source"] == "settings.signOn"
    assert rows[0]["extraction_mode"] == "explicit_generic"
    assert rows[0]["acs_source_field"] == "settings.signOn.ssoAcsUrl"
    assert rows[0]["sp_entity_source_field"] == "settings.signOn.audience"
    assert rows[0]["target_product_family"] == "generic_saml"
    assert rows[0]["route_conflicts"] == []


def test_org2org_saml_uses_exact_oin_acs_and_audience_fields():
    app = _application(
        name="okta_org2org",
        settings={
            "app": {
                "acsUrl": "https://target.example.test/sso/saml2/0oa_target",
                "audRestriction": (
                    "https://www.okta.com/saml2/service-provider/target"
                ),
                "baseUrl": "https://target.example.test/",
            },
            "signOn": {"idpIssuer": None},
        },
        saml_metadata_entity_id="http://www.okta.com/exk_org2org",
        saml_metadata_sso_url=(
            "https://source.example.test/app/okta_org2org/exk_org2org/sso/saml"
        ),
    )

    rows = saml_acs_rows(app)

    assert len(rows) == 1
    assert rows[0]["acs_url"] == ("https://target.example.test/sso/saml2/0oa_target")
    assert rows[0]["sp_entity_id"] == (
        "https://www.okta.com/saml2/service-provider/target"
    )
    assert rows[0]["route_source"] == "settings.app"
    assert rows[0]["extraction_mode"] == "oin_explicit_fields"
    assert rows[0]["acs_source_field"] == "settings.app.acsUrl"
    assert rows[0]["sp_entity_source_field"] == "settings.app.audRestriction"
    assert rows[0]["target_product_family"] == "okta_org2org"


def test_oidc_org2org_never_enters_saml_route_extraction():
    app = _application(
        name="okta_org2org",
        signOnMode="OPENID_CONNECT",
        settings={
            "app": {
                "acsUrl": "https://target.example.test/sso/saml2/0oa_target",
                "audRestriction": "https://www.okta.com/saml2/service-provider",
            }
        },
    )

    assert saml_acs_rows(app) == []
    assert saml_federation_provider_row(app) is None


def test_org2org_requires_exact_saml_mode_for_every_normalized_fact():
    for sign_on_mode in ("OPENID_CONNECT", "OIDC", "SWA", None, "unknown"):
        app = _application(
            name="okta_org2org",
            signOnMode=sign_on_mode,
            settings={
                "app": {
                    "acsUrl": "https://target.example.test/sso/saml2/target",
                    "audRestriction": (
                        "https://www.okta.com/saml2/service-provider/target"
                    ),
                    "baseUrl": "https://target.example.test/",
                },
                "signOn": {
                    "idpIssuer": "http://www.okta.com/exk_org2org",
                    "subjectNameIdTemplate": "${source.login}",
                },
            },
            saml_metadata_entity_id="http://www.okta.com/exk_org2org",
            saml_metadata_sso_url=(
                "https://source.example.test/app/okta_org2org/exk/sso/saml"
            ),
        )
        app_user = _application_user(
            app_name="okta_org2org",
            app_sign_on_mode=sign_on_mode,
        )

        assert saml_federation_provider_row(app) is None
        assert saml_issuer_row(app) is None
        assert saml_acs_rows(app) == []
        assert saml_claim_mapping_rows(app) == []
        assert ek.SAML_ELIGIBLE_FOR not in {edge.kind for edge in app_user.edges}


def test_inbound_normalization_requires_saml_idp_type_and_protocol():
    for idp_type, protocol_type in (("OIDC", "SAML2"), ("SAML2", "OIDC")):
        idp = _identity_provider(
            type=idp_type,
            protocol={
                "type": protocol_type,
                "endpoints": {
                    "sso": {"url": "https://idp.example.test/sso"},
                    "acs": {"type": "INSTANCE"},
                    "authorization": {"url": "https://idp.example.test/authorize"},
                },
                "credentials": {
                    "trust": {
                        "issuer": "https://idp.example.test/saml/issuer",
                        "audience": "http://www.okta.com/0oa_idp",
                    }
                },
            },
        )
        idp_user = _idp_user(
            idp_type=idp_type,
            idp_protocol_type=protocol_type,
        )

        assert saml_service_provider_row(idp, TEST_TENANT_DOMAIN) is None
        assert saml_trusted_issuer_row(idp, TEST_TENANT_DOMAIN) is None
        assert saml_sp_acs_rows(idp) == []
        edge_kinds = {edge.kind for edge in idp_user.edges}
        assert ek.IDENTITY_PROVIDER_FOR in edge_kinds
        assert ek.SAML_HAS_ACCOUNT not in edge_kinds


def test_jamf_oin_route_uses_allowlisted_documented_paths():
    app = _application(
        name="jamfsoftwareserver",
        settings={
            "app": {"domain": "sol.jamfcloud.com"},
            "signOn": {"idpIssuer": None},
        },
        saml_metadata_entity_id="http://www.okta.com/exk_jamf",
    )

    rows = saml_acs_rows(app)

    assert len(rows) == 1
    assert rows[0]["acs_url"] == "https://sol.jamfcloud.com/saml/SSO"
    assert rows[0]["sp_entity_id"] == "https://sol.jamfcloud.com/saml/metadata"
    assert rows[0]["route_source"] == "settings.app+documented_jamf_route"
    assert rows[0]["extraction_mode"] == "allowlisted_deterministic_route"
    assert rows[0]["acs_source_field"] == "settings.app.domain"
    assert rows[0]["sp_entity_source_field"] == "settings.app.domain"
    assert rows[0]["target_product_family"] == "jamf_pro"


def test_jamf_oin_route_fails_closed_for_absent_or_malformed_domain():
    invalid_domains = [
        None,
        "",
        "https://sol.jamfcloud.com",
        "sol.jamfcloud.com/saml",
        "sol..jamfcloud.com",
        '"sol.jamfcloud.com"',
    ]

    for domain in invalid_domains:
        app = _application(
            name="jamfsoftwareserver",
            settings={
                "app": {"domain": domain},
                "signOn": {"idpIssuer": None},
            },
            saml_metadata_entity_id="http://www.okta.com/exk_jamf",
        )
        assert saml_acs_rows(app) == []
        provider = saml_federation_provider_row(app)
        assert provider is not None
        assert provider["acs_ids"] == []
        assert any(
            "settings.app.domain" in item for item in provider["route_diagnostics"]
        )


def test_globalprotect_oin_route_uses_documented_base_url():
    app = _application(
        name="panw_globalprotect",
        settings={
            "app": {"baseURL": "https://vpn.example.test:443"},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_globalprotect"},
        },
    )

    rows = saml_acs_rows(app)

    assert len(rows) == 1
    assert rows[0]["acs_url"] == ("https://vpn.example.test:443/SAML20/SP/ACS")
    assert rows[0]["sp_entity_id"] == ("https://vpn.example.test:443/SAML20/SP")
    assert rows[0]["route_source"] == ("settings.app+documented_globalprotect_route")
    assert rows[0]["extraction_mode"] == "allowlisted_deterministic_route"
    assert rows[0]["acs_source_field"] == "settings.app.baseURL"
    assert rows[0]["sp_entity_source_field"] == "settings.app.baseURL"
    assert rows[0]["target_product_family"] == "palo_alto_globalprotect"


def test_globalprotect_oin_route_fails_closed_for_invalid_base_url():
    invalid_base_urls = [
        None,
        "",
        "vpn.example.test",
        "http://vpn.example.test",
        "https://user@vpn.example.test",
        "https://vpn.example.test/SAML20/SP/ACS",
        "https://vpn.example.test?tenant=example",
        "https://vpn.example.test:",
        " https://vpn.example.test",
        "\x00https://vpn.example.test",
        "https://vpn.example.test\x7f",
        "https://${org.baseURL}",
    ]

    for base_url in invalid_base_urls:
        app = _application(
            name="panw_globalprotect",
            settings={
                "app": {"baseURL": base_url},
                "signOn": {"idpIssuer": "http://www.okta.com/exk_globalprotect"},
            },
        )

        assert saml_acs_rows(app) == []
        provider = saml_federation_provider_row(app)
        assert provider is not None
        assert provider["acs_ids"] == []
        assert provider["route_diagnostics"] == [
            "missing_or_malformed_settings.app.baseURL"
        ]


@pytest.mark.parametrize(
    ("domain", "expected_acs"),
    [
        ("example-workspace", "https://example-workspace.slack.com/sso/saml"),
        (
            "example-org.enterprise",
            "https://example-org.enterprise.slack.com/sso/saml",
        ),
    ],
)
def test_slack_oin_route_uses_documented_domain_contract(domain, expected_acs):
    app = _application(
        name="slack",
        settings={
            "app": {"domain": domain},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_slack"},
        },
    )

    rows = saml_acs_rows(app)

    assert len(rows) == 1
    assert rows[0]["acs_url"] == expected_acs
    assert rows[0]["sp_entity_id"] == "https://slack.com"
    assert rows[0]["acs_source_field"] == "settings.app.domain"
    assert rows[0]["sp_entity_source_field"] == ("documented_static_slack_sp_entity")
    assert rows[0]["target_product_family"] == "slack"


@pytest.mark.parametrize(
    "domain",
    [None, "", "workspace.slack.com", "workspace.other", " workspace", "bad/path"],
)
def test_slack_oin_route_fails_closed_for_invalid_domain(domain):
    app = _application(
        name="slack",
        settings={
            "app": {"domain": domain},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_slack"},
        },
    )

    assert saml_acs_rows(app) == []
    provider = saml_federation_provider_row(app)
    assert provider is not None
    assert provider["route_diagnostics"] == ["missing_or_malformed_settings.app.domain"]


def test_miro_oin_route_uses_documented_default_for_null_custom_fields():
    app = _application(
        name="realtime_board",
        settings={
            "app": {"customAcsUrl": None, "customEntityId": None},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_miro"},
        },
    )

    rows = saml_acs_rows(app)

    assert len(rows) == 1
    assert rows[0]["acs_url"] == "https://miro.com/sso/saml"
    assert rows[0]["sp_entity_id"] == "https://miro.com/"
    assert rows[0]["target_product_family"] == "miro"
    assert rows[0]["route_source"] == "documented_miro_default_route"
    assert rows[0]["extraction_mode"] == "allowlisted_static_default_route"


def test_asana_oin_route_uses_observed_default_route():
    app = _application(
        name="asana",
        settings={
            "app": {},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_asana"},
        },
    )

    rows = saml_acs_rows(app)

    assert len(rows) == 1
    assert rows[0]["acs_url"] == "https://app.asana.com/-/saml/consume"
    assert rows[0]["sp_entity_id"] == "https://app.asana.com"
    assert rows[0]["target_product_family"] == "asana"
    assert rows[0]["route_source"] == "documented_asana_default_route"
    assert rows[0]["extraction_mode"] == "allowlisted_static_default_route"


@pytest.mark.parametrize(
    ("route_field", "route_value", "diagnostic"),
    [
        (
            "ssoAcsUrlOverride",
            "https://app.asana.com/-/saml/consume",
            "missing_authoritative_sp_entity_evidence",
        ),
        (
            "audienceOverride",
            "https://app.asana.com",
            "missing_authoritative_acs_evidence",
        ),
    ],
)
def test_asana_oin_route_fails_closed_with_partial_explicit_route(
    route_field,
    route_value,
    diagnostic,
):
    app = _application(
        name="asana",
        settings={
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk_asana",
                route_field: route_value,
            },
        },
    )

    assert saml_acs_rows(app) == []
    provider = saml_federation_provider_row(app)
    assert provider is not None
    assert provider["acs_ids"] == []
    assert provider["route_diagnostics"] == [diagnostic]


def test_zoom_single_vanity_oin_route_uses_documented_subdomain_contract():
    app = _application(
        name="zoomus",
        settings={
            "app": {"subDomain": "example-company"},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_zoom"},
        },
    )

    rows = saml_acs_rows(app)

    assert len(rows) == 1
    assert rows[0]["acs_url"] == "https://example-company.zoom.us/saml/SSO"
    assert rows[0]["sp_entity_id"] == "https://example-company.zoom.us"
    assert rows[0]["acs_source_field"] == "settings.app.subDomain"
    assert rows[0]["sp_entity_source_field"] == "settings.app.subDomain"
    assert rows[0]["target_product_family"] == "zoom"


@pytest.mark.parametrize(
    "subdomain",
    [None, "", "example.zoom.us", " example", "bad/path", "example\x00"],
)
def test_zoom_single_vanity_route_fails_closed_without_one_label(subdomain):
    app = _application(
        name="zoomus",
        settings={
            "app": {"subDomain": subdomain},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_zoom"},
        },
    )

    assert saml_acs_rows(app) == []
    provider = saml_federation_provider_row(app)
    assert provider is not None
    assert provider["route_diagnostics"] == [
        "missing_or_malformed_settings.app.subDomain"
    ]


def test_github_organization_oin_route_uses_recognized_org_setting():
    app = _application(
        name="githubcloud",
        settings={
            "app": {"githubOrg": "k-nexus-global"},
            "signOn": {"idpIssuer": "http://www.okta.com/exk123"},
        },
    )

    rows = saml_acs_rows(app)

    assert len(rows) == 1
    assert rows[0]["acs_url"] == ("https://github.com/orgs/k-nexus-global/saml/consume")
    assert rows[0]["sp_entity_id"] == "https://github.com/orgs/k-nexus-global"
    assert rows[0]["target_product_family"] == "github_organization"
    assert rows[0]["acs_source_field"] == "settings.app.githubOrg"


def test_explicit_generic_route_wins_over_conflicting_oin_default():
    app = _application(
        name="jamfsoftwareserver",
        settings={
            "app": {"domain": "derived.jamfcloud.com"},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "ssoAcsUrlOverride": "https://explicit.example.test/saml/consume",
                "audienceOverride": "https://explicit.example.test/saml/metadata",
            },
        },
    )

    rows = saml_acs_rows(app)

    assert len(rows) == 1
    assert rows[0]["acs_url"] == "https://explicit.example.test/saml/consume"
    assert rows[0]["sp_entity_id"] == ("https://explicit.example.test/saml/metadata")
    assert rows[0]["extraction_mode"] == "explicit_generic"
    assert rows[0]["acs_source_field"] == "settings.signOn.ssoAcsUrlOverride"
    assert rows[0]["sp_entity_source_field"] == ("settings.signOn.audienceOverride")
    assert rows[0]["route_conflicts"] == [
        "explicit_generic_route_overrides_conflicting_oin_route"
    ]

    provider = saml_federation_provider_row(app)
    assert provider is not None
    assert provider["route_diagnostics"] == rows[0]["route_conflicts"]


def test_explicit_acs_array_does_not_cross_product_with_conflicting_audiences():
    app = _application(
        settings={
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "spIssuer": "https://sp-one.example.test/saml",
                "audience": "https://sp-two.example.test/saml",
                "acsEndpoints": [
                    {"url": "https://sp.example.test/saml/one", "index": 0},
                    {"url": "https://sp.example.test/saml/two", "index": 1},
                ],
            },
        },
    )

    assert saml_acs_rows(app) == []
    provider = saml_federation_provider_row(app)
    assert provider is not None
    assert provider["acs_ids"] == []
    assert "conflicting_explicit_sp_entity_fields" in provider["route_diagnostics"]


def test_multiple_explicit_acs_endpoints_preserve_one_to_one_route_tuples():
    app = _application(
        settings={
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "audience": "https://sp.example.test/saml",
                "acsEndpoints": [
                    {"url": "https://sp.example.test/saml/one", "index": 0},
                    {"url": "https://sp.example.test/saml/two", "index": 1},
                ],
            },
        },
    )

    rows = saml_acs_rows(app)

    assert [(row["acs_url"], row["sp_entity_id"]) for row in rows] == [
        (
            "https://sp.example.test/saml/one",
            "https://sp.example.test/saml",
        ),
        (
            "https://sp.example.test/saml/two",
            "https://sp.example.test/saml",
        ),
    ]
    assert [row["acs_source_field"] for row in rows] == [
        "settings.signOn.acsEndpoints[0].url",
        "settings.signOn.acsEndpoints[1].url",
    ]


def test_explicit_route_dedup_preserves_distinct_endpoint_metadata():
    acs_url = "https://sp.example.test/saml/acs"
    post_binding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
    redirect_binding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
    base_endpoint = {
        "url": acs_url,
        "index": 0,
        "binding": post_binding,
        "isDefault": True,
    }
    app = _application(
        settings={
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "audience": "https://sp.example.test/saml",
                "acsEndpoints": [
                    base_endpoint,
                    {**base_endpoint, "index": 1},
                    {**base_endpoint, "binding": redirect_binding},
                    {**base_endpoint, "isDefault": False},
                    base_endpoint,
                ],
            },
        }
    )

    rows = saml_acs_rows(app)

    assert [(row["index"], row["binding"], row["is_default"]) for row in rows] == [
        (0, post_binding, True),
        (1, post_binding, True),
        (0, redirect_binding, True),
        (0, post_binding, False),
    ]


def test_oin_profile_preserves_multiple_routes_through_normalization(monkeypatch):
    profile = RouteProfile(
        profile_id="test_multi_route_normalization",
        app_keys=("test_multi_route_oin",),
        variables=(
            RouteVariable(
                name="tenant",
                app_field="tenant",
                validator=present_string,
                diagnostic="missing_settings.app.tenant",
            ),
        ),
        routes=(
            RouteTemplate(
                acs="https://{tenant}.example.test/saml/primary",
                sp_entity="https://{tenant}.example.test/saml",
                acs_variables=("tenant",),
                sp_entity_variables=("tenant",),
                index=0,
            ),
            RouteTemplate(
                acs="https://{tenant}.example.test/saml/secondary",
                sp_entity="https://{tenant}.example.test/saml",
                acs_variables=("tenant",),
                sp_entity_variables=("tenant",),
                index=1,
                is_default=False,
            ),
        ),
        target_product_family="test_product",
        route_source="settings.app+test_route",
        extraction_mode="allowlisted_deterministic_route",
        evidence_references=("test:evidence",),
        evidence_reviewed_at="2026-08-13",
    )
    monkeypatch.setitem(
        oin_route_registry.OIN_ROUTE_REGISTRY,
        "test_multi_route_oin",
        profile,
    )
    app = _application(
        name="test_multi_route_oin",
        settings={
            "app": {"tenant": "acme"},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_multi"},
        },
    )

    rows = saml_acs_rows(app)

    assert [row["acs_url"] for row in rows] == [
        "https://acme.example.test/saml/primary",
        "https://acme.example.test/saml/secondary",
    ]
    assert [row["id"] for row in rows] == [
        "okta:saml:acs:0oa_saml:0",
        "okta:saml:acs:0oa_saml:1",
    ]
    assert [row["index"] for row in rows] == [0, 1]


def test_oin_routes_preserve_resolver_diagnostics_through_normalization(monkeypatch):
    route = SamlRouteEvidence(
        acs_url="https://example.test/saml/acs",
        sp_entity_id="https://example.test/saml",
        index=0,
        binding=None,
        is_default=True,
        target_product_family="test_product",
        route_source="test_route",
        extraction_mode="test",
        acs_source_field="test.acs",
        sp_entity_source_field="test.entity",
    )
    provider = CallableRouteProvider(
        profile_id="test_diagnostic_route",
        app_keys=("test_diagnostic_route",),
        app_fields=(),
        resolver=lambda _: route_resolution(
            routes=(route,), diagnostics=("resolver_evidence",)
        ),
        evidence_references=("test:evidence",),
        evidence_reviewed_at="2026-08-19",
    )
    monkeypatch.setitem(
        oin_route_registry.OIN_ROUTE_REGISTRY,
        "test_diagnostic_route",
        provider,
    )
    app = _application(
        name="test_diagnostic_route",
        settings={
            "app": {},
            "signOn": {"idpIssuer": "http://www.okta.com/exk_diagnostic"},
        },
    )

    provider_row = saml_federation_provider_row(app)

    assert provider_row is not None
    assert provider_row["acs_ids"] == ["okta:saml:acs:0oa_saml:0"]
    assert provider_row["route_diagnostics"] == ["resolver_evidence"]


def test_okta_metadata_is_issuer_evidence_not_downstream_route_evidence():
    app = _application(
        name="unknown_oin_saml",
        settings={"app": {"domain": "sp.example.test"}, "signOn": {}},
        saml_metadata_entity_id="http://www.okta.com/exk_metadata",
        saml_metadata_sso_url=(
            "https://source.example.test/app/unknown/exk_metadata/sso/saml"
        ),
    )

    issuer = saml_issuer_row(app)
    provider = saml_federation_provider_row(app)

    assert issuer is not None
    assert issuer["entity_id"] == "http://www.okta.com/exk_metadata"
    assert saml_acs_rows(app) == []
    assert provider is not None
    assert provider["acs_ids"] == []
    assert provider["route_diagnostics"] == [
        "missing_authoritative_acs_and_sp_entity_evidence"
    ]


def test_saml_eligible_for_uses_configured_match_value():
    app_user = _application_user()

    assert saml_application_match_values(app_user) == ["alice.saml@example.test"]

    edges = list(app_user.edges)
    eligible = [edge for edge in edges if edge.kind == ek.SAML_ELIGIBLE_FOR]
    assert len(eligible) == 1
    assert eligible[0].start.value == "00U_SAML_USER"
    assert eligible[0].end.value == "OKTA:SAML:PROVIDER:0OA_SAML"
    assert eligible[0].properties.match_values == ["alice.saml@example.test"]
    assert eligible[0].properties.email_match_values == []
    assert eligible[0].properties.scoped_exact_match_values == [
        "alice.saml@example.test"
    ]
    assert eligible[0].properties.schema_contract_version == SAML_CONTRACT_VERSION
    assert eligible[0].properties.source_property == "source.login"
    assert eligible[0].properties.assignment_source == "direct_assignment"


def test_saml_eligible_for_promotes_standard_email_nameid() -> None:
    app_user = _application_user(
        app_subject_name_id_template="${source.login}",
        app_subject_name_id_format=(
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
        ),
    )

    eligible = next(
        edge for edge in app_user.edges if edge.kind == ek.SAML_ELIGIBLE_FOR
    )

    assert eligible.properties.match_values == ["alice.saml@example.test"]
    assert eligible.properties.email_match_values == ["alice.saml@example.test"]
    assert eligible.properties.scoped_exact_match_values == []


def test_source_login_email_normalization_fixture() -> None:
    fixture_path = (
        Path(__file__).parent
        / "test_data"
        / "saml"
        / "source_login_email_corroboration.json"
    )
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))

    for case in fixture["cases"]:
        app_user = _application_user(
            app_status="ACTIVE",
            **case.get("application_user", {}),
        )
        app_user._lookup = _SamlLookup(
            status="ACTIVE",
            source_profile=case.get("source_profile"),
            claim_mappings=tuple(case["claim_mappings"]),
        )

        eligible = next(
            edge for edge in app_user.edges if edge.kind == ek.SAML_ELIGIBLE_FOR
        )
        actual = {
            "match_values": eligible.properties.match_values,
            "email_match_values": eligible.properties.email_match_values,
            "scoped_exact_match_values": (
                eligible.properties.scoped_exact_match_values
            ),
            "incomplete_match_value_fields": (
                eligible.properties.incomplete_match_value_fields
            ),
            "source_properties": eligible.properties.source_properties,
        }

        assert actual == case["expected"], case["name"]


def test_saml_assignment_materializes_all_resolvable_claim_values() -> None:
    app_user = _application_user(
        app_status="ACTIVE",
        scope="GROUP",
        profile={
            "login": "app-alice",
            "email": "app-alice@example.test",
            "employeeNumber": "APP-1007",
        },
    )
    app_user._lookup = _SamlLookup(
        status="ACTIVE",
        source_profile={
            "login": "Alice.Login",
            "email": "Alice@Example.TEST",
            "employeeNumber": "E-1007",
            "blankCode": "   ",
        },
        claim_mappings=(
            _claim_mapping(0),
            _claim_mapping(
                1,
                claim_name="email",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="user.email",
                expression="user.email",
                format=None,
                name_format=("urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"),
            ),
            _claim_mapping(
                2,
                claim_name="UPN",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="user.email",
                expression="user.email",
                format=None,
            ),
            _claim_mapping(
                3,
                claim_name="urn:example:employeeNumber",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="user.employeeNumber",
                expression="user.employeeNumber",
                format=None,
            ),
            _claim_mapping(
                4,
                claim_name="email",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="user.email",
                expression="user.email",
                format=None,
            ),
            _claim_mapping(
                5,
                claim_name="http://schemas.microsoft.com/identity/claims/objectidentifier",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="user.objectId",
                expression="user.objectId",
                format=None,
            ),
            _claim_mapping(
                6,
                claim_name="urn:example:blankCode",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="user.blankCode",
                expression="user.blankCode",
                format=None,
            ),
            _claim_mapping(
                7,
                claim_name="email",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="String.toLowerCase(user.email)",
                expression="String.toLowerCase(user.email)",
                format=None,
            ),
            _claim_mapping(
                8,
                claim_name="http://schemas.xmlsoap.org/claims/Group",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property=None,
                expression='{"name":"groups","type":"GROUP"}',
                format=None,
            ),
            _claim_mapping(
                9,
                claim_name="email",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="user.login",
                expression="user.email",
                format=None,
            ),
            _claim_mapping(
                10,
                claim_name="urn:example:applicationEmployeeNumber",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="appuser.employeeNumber",
                expression="appuser.employeeNumber",
                format=None,
            ),
        ),
    )

    saml_edges = [
        edge
        for edge in app_user.edges
        if edge.kind in {ek.SAML_ELIGIBLE_FOR, ek.SAML_HAS_CLAIM_VALUE}
    ]
    eligible = next(edge for edge in saml_edges if edge.kind == ek.SAML_ELIGIBLE_FOR)

    assert eligible.properties.match_values == [
        "Alice.Login",
        "Alice@Example.TEST",
    ]
    assert eligible.properties.email_match_values == ["alice@example.test"]
    assert eligible.properties.upn_match_values == ["alice@example.test"]
    assert eligible.properties.entra_object_id_match_values == []
    assert eligible.properties.scoped_exact_match_values == []
    assert eligible.properties.incomplete_match_value_fields == [
        "email_match_values",
        "entra_object_id_match_values",
    ]
    assert eligible.properties.assignment_source == "group_assignment"
    assert eligible.properties.source_properties == [
        "source.login",
        "user.email",
    ]

    claim_edges = {
        edge.end.value: edge
        for edge in saml_edges
        if edge.kind == ek.SAML_HAS_CLAIM_VALUE
    }
    assert claim_edges[
        "OKTA:SAML:CLAIM-MAPPING:0OA_SAML:3"
    ].properties.match_values == ["E-1007"]
    assert claim_edges[
        "OKTA:SAML:CLAIM-MAPPING:0OA_SAML:3"
    ].properties.canonical_match_values == ["E-1007"]
    assert claim_edges[
        "OKTA:SAML:CLAIM-MAPPING:0OA_SAML:10"
    ].properties.match_values == ["APP-1007"]
    for mapping_id in (
        "OKTA:SAML:CLAIM-MAPPING:0OA_SAML:6",
        "OKTA:SAML:CLAIM-MAPPING:0OA_SAML:8",
    ):
        assert claim_edges[mapping_id].properties.match_values == []
        assert claim_edges[mapping_id].properties.canonical_match_values == []
        assert claim_edges[mapping_id].properties.incomplete is True

    emitted = json.loads(json.dumps([asdict(edge) for edge in saml_edges]))
    assert len(emitted) == 5
    assert emitted[0]["properties"]["schema_contract_version"] == (
        SAML_CONTRACT_VERSION
    )


def test_saml_assignment_fails_closed_when_mapping_data_is_unavailable() -> None:
    app_user = _application_user(app_status="ACTIVE")
    app_user._lookup = _SamlLookup(
        status="ACTIVE",
        source_profile={
            "login": "must-not-be-inferred",
            "email": "must-not-be-inferred@example.test",
        },
        claim_mappings=(),
    )

    eligible = next(
        edge for edge in app_user.edges if edge.kind == ek.SAML_ELIGIBLE_FOR
    )

    assert eligible.properties.match_values == []
    assert eligible.properties.email_match_values == []
    assert eligible.properties.upn_match_values == []
    assert eligible.properties.entra_object_id_match_values == []
    assert eligible.properties.scoped_exact_match_values == []
    assert eligible.properties.incomplete_match_value_fields == [
        "email_match_values",
        "upn_match_values",
        "entra_object_id_match_values",
        "scoped_exact_match_values",
    ]


def test_saml_assignment_does_not_substitute_app_profile_for_missing_source() -> None:
    app_user = _application_user(
        app_status="ACTIVE",
        profile={"email": "app-profile@example.test"},
        credentials={"userName": "app-username@example.test"},
    )
    app_user._lookup = _SamlLookup(
        status="ACTIVE",
        source_profile=None,
        claim_mappings=(
            _claim_mapping(
                1,
                claim_name="email",
                mapping_type="configured_attribute",
                claim_type="attribute",
                source_property="user.email",
                expression="user.email",
                format=None,
            ),
        ),
    )

    eligible = next(
        edge for edge in app_user.edges if edge.kind == ek.SAML_ELIGIBLE_FOR
    )

    assert eligible.properties.match_values == []
    assert eligible.properties.email_match_values == []
    assert eligible.properties.incomplete_match_value_fields == ["email_match_values"]


def test_transient_nameid_is_explanatory_only() -> None:
    app_user = _application_user(app_status="ACTIVE")
    app_user._lookup = _SamlLookup(
        status="ACTIVE",
        source_profile={"login": "temporary-subject-123"},
        claim_mappings=(
            _claim_mapping(
                0,
                format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            ),
        ),
    )

    saml_edges = [
        edge
        for edge in app_user.edges
        if edge.kind in {ek.SAML_ELIGIBLE_FOR, ek.SAML_HAS_CLAIM_VALUE}
    ]
    eligible = next(edge for edge in saml_edges if edge.kind == ek.SAML_ELIGIBLE_FOR)
    claim_value = next(
        edge for edge in saml_edges if edge.kind == ek.SAML_HAS_CLAIM_VALUE
    )

    assert eligible.properties.match_values == []
    assert eligible.properties.email_match_values == []
    assert eligible.properties.upn_match_values == []
    assert eligible.properties.scoped_exact_match_values == []
    assert claim_value.properties.match_values == ["temporary-subject-123"]
    assert claim_value.properties.canonical_match_values == []
    assert claim_value.properties.unsafe_match_values == ["temporary-subject-123"]


def test_saml_assertion_edges_respect_provider_and_principal_lifecycle() -> None:
    mappings = (_claim_mapping(0),)
    for app_status, principal_status in (
        ("INACTIVE", "ACTIVE"),
        ("ACTIVE", "SUSPENDED"),
        ("ACTIVE", "DEPROVISIONED"),
        ("ACTIVE", "STAGED"),
        ("ACTIVE", "LOCKED_OUT"),
    ):
        app_user = _application_user(app_status=app_status)
        app_user._lookup = _SamlLookup(
            status=principal_status,
            source_profile={"login": "Alice.Login"},
            claim_mappings=mappings,
        )

        assert not [
            edge
            for edge in app_user.edges
            if edge.kind in {ek.SAML_ELIGIBLE_FOR, ek.SAML_HAS_CLAIM_VALUE}
        ]


def test_saml_service_provider_links_only_to_resolved_route_nodes():
    idp = _identity_provider()

    service_provider = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)
    issuer = saml_trusted_issuer_row(idp, TEST_TENANT_DOMAIN)
    acs_rows = saml_sp_acs_rows(idp)

    assert service_provider is not None
    assert issuer is not None
    assert service_provider["id"] == "okta:saml:service-provider:0oa_idp"
    assert service_provider["issuer_id"] == issuer["id"]
    assert service_provider["acs_ids"] == [acs_rows[0]["id"]]
    assert issuer["entity_id"] == "https://idp.example.test/saml/issuer"
    assert acs_rows == [
        {
            "id": "okta:saml:sp-acs:0oa_idp:0",
            "app_id": "0oa_idp",
            "app_name": "Example inbound SAML",
            "app_label": "Example inbound SAML",
            "source_object_kind": "Okta_IdentityProvider",
            "acs_url": "https://example.okta.test/sso/saml2/0oa_idp",
            "sp_entity_id": "http://www.okta.com/0oa_idp",
            "index": 0,
            "binding": "HTTP-POST",
            "is_default": True,
        }
    ]

    edge_kinds = [edge.kind for edge in _inbound_provider(idp).edges]
    assert edge_kinds == [
        ek.SAML_IMPLEMENTS,
        ek.SAML_TRUSTS_ISSUER,
        ek.SAML_HAS_ASSERTION_CONSUMER_SERVICE,
    ]


def test_saml_trusted_issuer_is_shared_by_entity_id_without_scalar_idp_owner():
    first_idp = _identity_provider(id="0oa_first", name="First inbound SAML")
    second_idp = _identity_provider(id="0oa_second", name="Second inbound SAML")

    first_issuer = saml_trusted_issuer_row(first_idp, TEST_TENANT_DOMAIN)
    second_issuer = saml_trusted_issuer_row(second_idp, TEST_TENANT_DOMAIN)
    first_service_provider = saml_service_provider_row(first_idp, TEST_TENANT_DOMAIN)
    second_service_provider = saml_service_provider_row(second_idp, TEST_TENANT_DOMAIN)

    assert first_issuer is not None
    assert second_issuer is not None
    assert first_service_provider is not None
    assert second_service_provider is not None

    expected_issuer_id = (
        "okta:saml:trusted-issuer:"
        "4849dbd45967548db08ee7b0cdd4fb3e34447775746e4656cadaf598bd979e08"
    )
    assert first_issuer == {
        "id": expected_issuer_id,
        "entity_id": "https://idp.example.test/saml/issuer",
    }
    assert second_issuer == first_issuer
    assert SamlTrustedIssuer.model_validate(first_issuer).model_dump() == first_issuer
    assert first_service_provider["issuer_id"] == expected_issuer_id
    assert second_service_provider["issuer_id"] == expected_issuer_id

    first = _inbound_provider(first_idp)
    second = _inbound_provider(second_idp)
    first_edges = list(first.edges)
    second_edges = list(second.edges)
    first_trust = next(
        edge for edge in first_edges if edge.kind == ek.SAML_TRUSTS_ISSUER
    )
    second_trust = next(
        edge for edge in second_edges if edge.kind == ek.SAML_TRUSTS_ISSUER
    )
    assert first_trust.start.value == first.as_node.id
    assert second_trust.start.value == second.as_node.id
    assert (
        first_trust.end.value
        == second_trust.end.value
        == shared_issuer_id(first_issuer["entity_id"])
    )


def test_saml_trusted_issuer_id_isolated_between_tenants():
    first_idp = _identity_provider(id="0oa_preview1")
    second_idp = _identity_provider(id="0oa_preview2")
    first_tenant = "preview1.okta.test"
    second_tenant = "preview2.okta.test"

    first_issuer = saml_trusted_issuer_row(first_idp, first_tenant)
    second_issuer = saml_trusted_issuer_row(second_idp, second_tenant)
    first_service_provider = saml_service_provider_row(first_idp, first_tenant)
    second_service_provider = saml_service_provider_row(second_idp, second_tenant)

    assert first_issuer is not None
    assert second_issuer is not None
    assert first_service_provider is not None
    assert second_service_provider is not None
    assert first_issuer["entity_id"] == second_issuer["entity_id"]
    assert first_issuer["id"] != second_issuer["id"]
    assert first_issuer["id"] == saml_trusted_issuer_id(
        first_issuer["entity_id"], first_tenant
    )
    assert second_issuer["id"] == saml_trusted_issuer_id(
        second_issuer["entity_id"], second_tenant
    )
    assert first_service_provider["issuer_id"] == first_issuer["id"]
    assert second_service_provider["issuer_id"] == second_issuer["id"]


def test_saml_trusted_issuer_preserves_source_whitespace_in_identity():
    exact_issuer = "https://idp.example.test/saml/issuer"
    padded_issuer = f" {exact_issuer} "
    exact_idp = _identity_provider(id="0oa_exact")
    padded_idp = _identity_provider(id="0oa_padded")
    exact_idp.protocol.credentials.trust.issuer = exact_issuer
    padded_idp.protocol.credentials.trust.issuer = padded_issuer

    exact_row = saml_trusted_issuer_row(exact_idp, TEST_TENANT_DOMAIN)
    padded_row = saml_trusted_issuer_row(padded_idp, TEST_TENANT_DOMAIN)
    padded_service_provider = saml_service_provider_row(padded_idp, TEST_TENANT_DOMAIN)

    assert exact_row is not None
    assert padded_row is not None
    assert padded_service_provider is not None
    assert exact_row["entity_id"] == exact_issuer
    assert padded_row["entity_id"] == padded_issuer
    assert exact_row["id"] == saml_trusted_issuer_id(exact_issuer, TEST_TENANT_DOMAIN)
    assert padded_row["id"] == saml_trusted_issuer_id(padded_issuer, TEST_TENANT_DOMAIN)
    assert exact_row["id"] != padded_row["id"]
    assert padded_service_provider["issuer_id"] == padded_row["id"]

    whitespace_only_idp = _identity_provider(id="0oa_whitespace_only")
    whitespace_only_idp.protocol.credentials.trust.issuer = "   "
    whitespace_only_row = saml_trusted_issuer_row(
        whitespace_only_idp, TEST_TENANT_DOMAIN
    )

    assert whitespace_only_row is not None
    assert whitespace_only_row["entity_id"] == "   "

    exact_node = SamlTrustedIssuer.model_validate(exact_row)
    padded_node = SamlTrustedIssuer.model_validate(padded_row)
    blank_node = SamlTrustedIssuer.model_validate(whitespace_only_row)
    for node in (exact_node, padded_node, blank_node):
        node._lookup = _SamlLookup()
    assert exact_node.as_node.id == padded_node.as_node.id
    assert padded_node.as_node.properties.entity_id == exact_issuer
    assert blank_node.as_node is None

    for empty_issuer in (None, ""):
        empty_idp = _identity_provider(id=f"0oa_empty_{empty_issuer is None}")
        empty_idp.protocol.credentials.trust.issuer = empty_issuer
        assert saml_trusted_issuer_row(empty_idp, TEST_TENANT_DOMAIN) is None


def test_saml_service_provider_prefers_inbound_idp_metadata_routes():
    idp = _identity_provider(
        _links={
            "acs": {
                "href": "https://example.okta.test/sso/saml2",
                "type": "application/xml",
            }
        },
        saml_metadata_entity_id="https://www.okta.com/saml2/service-provider",
        saml_metadata_acs_endpoints=[
            {
                "url": "https://example.okta.test/sso/saml2/0oa_idp",
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
                "index": 0,
                "is_default": True,
            },
            {
                "url": "https://example.okta.test/sso/saml2/alternate",
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
                "index": 2,
                "is_default": False,
            },
        ],
    )

    service_provider = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)
    acs_rows = saml_sp_acs_rows(idp)

    assert service_provider is not None
    assert service_provider["sp_entity_id"] == (
        "https://www.okta.com/saml2/service-provider"
    )
    assert service_provider["acs_ids"] == [row["id"] for row in acs_rows]
    assert [row["acs_url"] for row in acs_rows] == [
        "https://example.okta.test/sso/saml2/0oa_idp",
        "https://example.okta.test/sso/saml2/alternate",
    ]
    assert [row["index"] for row in acs_rows] == [0, 2]
    assert [row["is_default"] for row in acs_rows] == [True, False]
    assert {row["route_source"] for row in acs_rows} == {"identity_provider_metadata"}


def test_org_shared_inbound_idp_adds_exact_trust_specific_acs_alias():
    idp = _identity_provider(
        id="0oaOrgTarget123",
        protocol={
            "type": "SAML2",
            "endpoints": {
                "sso": {
                    "url": "https://source.example.test/saml/sso",
                    "binding": "HTTP-POST",
                },
                "acs": {"binding": "HTTP-POST", "type": "ORG"},
            },
            "credentials": {
                "trust": {
                    "issuer": "http://www.okta.com/exkOrgSource123",
                    "audience": "https://www.okta.com/saml2/service-provider",
                }
            },
        },
        _links={
            "acs": {
                "href": "https://target.example.test/sso/saml2",
                "type": "application/xml",
            }
        },
        saml_metadata_entity_id="https://www.okta.com/saml2/service-provider",
        saml_metadata_acs_endpoints=[
            {
                "url": "https://target.example.test/sso/saml2",
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
                "index": 0,
                "is_default": True,
            }
        ],
    )

    rows = saml_sp_acs_rows(idp)

    assert [row["acs_url"] for row in rows] == [
        "https://target.example.test/sso/saml2",
        "https://target.example.test/sso/saml2/0oaOrgTarget123",
    ]
    assert rows[0]["route_source"] == "identity_provider_metadata"
    assert rows[0]["extraction_mode"] == "explicit_metadata"
    assert rows[1] == {
        "id": "okta:saml:sp-acs:0oaOrgTarget123:1",
        "app_id": "0oaOrgTarget123",
        "app_name": "Example inbound SAML",
        "app_label": "Example inbound SAML",
        "source_object_kind": "Okta_IdentityProvider",
        "acs_url": ("https://target.example.test/sso/saml2/0oaOrgTarget123"),
        "sp_entity_id": "https://www.okta.com/saml2/service-provider",
        "index": 1,
        "binding": "HTTP-POST",
        "is_default": False,
        "target_product_family": "okta_inbound_saml",
        "route_source": "identity_provider_api+documented_okta_trust_route",
        "extraction_mode": "allowlisted_deterministic_route",
        "acs_source_field": (
            "_links.acs.href+protocol.endpoints.acs.type+identity_provider.id"
        ),
        "sp_entity_source_field": "metadata.EntityDescriptor.entityID",
    }
    service_provider = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)
    assert service_provider is not None
    assert service_provider["acs_ids"] == [row["id"] for row in rows]


def test_org2org_app_pairs_with_org_mode_idp_trust_specific_alias():
    source_app = _application(
        id="0oaSourceOrg2Org",
        name="okta_org2org",
        settings={
            "app": {
                "acsUrl": ("https://target.example.test/sso/saml2/0oaOrgTarget123"),
                "audRestriction": "https://www.okta.com/saml2/service-provider",
                "baseUrl": "https://target.example.test/",
            },
            "signOn": {"idpIssuer": "http://www.okta.com/exkSourceOrg2Org"},
        },
    )
    target_idp = _identity_provider(
        id="0oaOrgTarget123",
        protocol={
            "type": "SAML2",
            "endpoints": {
                "sso": {
                    "url": "https://source.example.test/saml/sso",
                    "binding": "HTTP-POST",
                },
                "acs": {"binding": "HTTP-POST", "type": "ORG"},
            },
            "credentials": {
                "trust": {
                    "issuer": "http://www.okta.com/exkSourceOrg2Org",
                    "audience": "https://www.okta.com/saml2/service-provider",
                }
            },
        },
        _links={
            "acs": {
                "href": "https://target.example.test/sso/saml2",
                "type": "application/xml",
            }
        },
        saml_metadata_entity_id="https://www.okta.com/saml2/service-provider",
        saml_metadata_acs_endpoints=[
            {
                "url": "https://target.example.test/sso/saml2",
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
                "index": 0,
                "is_default": True,
            }
        ],
    )

    source_route = saml_acs_rows(source_app)[0]
    paired_routes = [
        row
        for row in saml_sp_acs_rows(target_idp)
        if (row["acs_url"], row["sp_entity_id"])
        == (source_route["acs_url"], source_route["sp_entity_id"])
    ]

    assert len(paired_routes) == 1
    assert paired_routes[0]["route_source"] == (
        "identity_provider_api+documented_okta_trust_route"
    )


def test_org_shared_inbound_idp_alias_derivation_fails_closed():
    cases = [
        {
            "status": "INACTIVE",
            "protocol": {
                "type": "SAML2",
                "endpoints": {
                    "sso": {
                        "url": "https://source.example.test/saml/sso",
                        "binding": "HTTP-POST",
                    },
                    "acs": {"binding": "HTTP-POST", "type": "ORG"},
                },
                "credentials": {
                    "trust": {
                        "issuer": "http://www.okta.com/exkOrgSource123",
                        "audience": ("https://www.okta.com/saml2/service-provider"),
                    }
                },
            },
        },
        {
            "protocol": {
                "type": "SAML2",
                "endpoints": {
                    "sso": {
                        "url": "https://source.example.test/saml/sso",
                        "binding": "HTTP-POST",
                    },
                    "acs": {"binding": "HTTP-POST", "type": "UNKNOWN"},
                },
                "credentials": {
                    "trust": {
                        "issuer": "http://www.okta.com/exkOrgSource123",
                        "audience": ("https://www.okta.com/saml2/service-provider"),
                    }
                },
            },
        },
        {
            "_links": {
                "acs": {
                    "href": "https://target.example.test/sso/saml2/",
                    "type": "application/xml",
                }
            }
        },
        {
            "saml_metadata_acs_endpoints": [
                {
                    "url": "https://other.example.test/sso/saml2",
                    "binding": ("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"),
                    "index": 0,
                    "is_default": True,
                }
            ]
        },
    ]

    for overrides in cases:
        idp_data = {
            "id": "0oaOrgTarget123",
            "protocol": {
                "type": "SAML2",
                "endpoints": {
                    "sso": {
                        "url": "https://source.example.test/saml/sso",
                        "binding": "HTTP-POST",
                    },
                    "acs": {"binding": "HTTP-POST", "type": "ORG"},
                },
                "credentials": {
                    "trust": {
                        "issuer": "http://www.okta.com/exkOrgSource123",
                        "audience": ("https://www.okta.com/saml2/service-provider"),
                    }
                },
            },
            "_links": {
                "acs": {
                    "href": "https://target.example.test/sso/saml2",
                    "type": "application/xml",
                }
            },
            "saml_metadata_entity_id": ("https://www.okta.com/saml2/service-provider"),
            "saml_metadata_acs_endpoints": [
                {
                    "url": "https://target.example.test/sso/saml2",
                    "binding": ("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"),
                    "index": 0,
                    "is_default": True,
                }
            ],
        }
        idp_data.update(overrides)
        idp = _identity_provider(**idp_data)

        rows = saml_sp_acs_rows(idp)

        assert all(
            row["acs_url"] != "https://target.example.test/sso/saml2/0oaOrgTarget123"
            for row in rows
        )


def test_saml_service_provider_is_emitted_when_route_metadata_is_partial():
    idp = _identity_provider(
        protocol={
            "type": "SAML2",
            "endpoints": {
                "sso": {
                    "url": "https://idp.example.test/saml/sso",
                    "binding": "HTTP-POST",
                },
                "acs": {"binding": "HTTP-POST", "type": "INSTANCE"},
            },
            "credentials": {"trust": {}},
        },
        _links={},
    )

    row = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)

    assert row is not None
    assert row["issuer_id"] is None
    assert row["acs_ids"] == []

    edge_kinds = [edge.kind for edge in _inbound_provider(idp).edges]
    assert edge_kinds == [ek.SAML_IMPLEMENTS]


def test_saml_has_account_uses_inbound_idp_subject_template():
    idp_user = _idp_user(
        idp_subject_user_name_template=(
            "idpuser.subjectNameId + '@' + idpuser.subjectNameQualifier"
        )
    )

    assert saml_idp_user_match_values(idp_user) == [
        "alice@example.test",
        "external-user-id",
    ]

    lookup = _SamlLookup(accounts=(_account_from_link(idp_user),))
    edges = list(_inbound_provider(_identity_provider(), lookup).edges)
    account_edges = [edge for edge in edges if edge.kind == ek.SAML_HAS_ACCOUNT]
    assert len(account_edges) == 1
    assert (
        account_edges[0].start.value
        == _inbound_provider(_identity_provider()).as_node.id
    )
    assert account_edges[0].end.value == "00U_OKTA_USER"
    assert account_edges[0].properties.match_values == [
        "alice@example.test",
        "external-user-id",
    ]
    assert account_edges[0].properties.scoped_exact_match_values == [
        "alice@example.test",
        "external-user-id",
    ]
    assert account_edges[0].properties.direct_binding is True
    assert account_edges[0].properties.schema_contract_version == (
        SAML_CONTRACT_VERSION
    )
    assert (
        account_edges[0].properties.source_field
        == "idpuser.subjectNameId + '@' + idpuser.subjectNameQualifier"
    )


@pytest.mark.parametrize(
    "idp_url",
    [
        "https://login.microsoftonline.com/example/saml2",
        "https://login.microsoftonline.us/31537af4-6d77-4bb9-a681-d2394888ea26/saml2",
    ],
)
def test_saml_has_account_types_entra_object_id_from_resolved_link(
    idp_url: str,
) -> None:
    object_id = "10ce139c-c176-470e-98b7-a2467ed97576"
    idp_user = _idp_user(
        externalId=None,
        profile={
            "email": "alice@example.test",
            "firstName": "Alice",
            "lastName": "Example",
            "subjectNameId": "alice",
            "subjectNameQualifier": "example.test",
            "msObjectIdentifier": object_id.upper(),
        },
        idp_url=idp_url,
        idp_subject_user_name_template="idpuser.email",
    )

    provider = _inbound_provider(
        _identity_provider(), _SamlLookup(accounts=(_account_from_link(idp_user),))
    )
    account = next(edge for edge in provider.edges if edge.kind == ek.SAML_HAS_ACCOUNT)

    assert account.properties.email_match_values == ["alice@example.test"]
    assert account.properties.entra_object_id_match_values == [object_id]
    assert account.properties.scoped_exact_match_values == []
    assert account.properties.direct_binding is True

    inbound_sso = next(edge for edge in idp_user.edges if edge.kind == ek.INBOUND_SSO)
    assert inbound_sso.start.value == object_id.upper()


def test_inbound_automatic_username_policy_emits_canonical_rule_and_accounts():
    idp = _identity_provider(policy=_automatic_username_policy())

    rule_row = saml_account_resolution_rule_row(idp)
    field_row = saml_account_resolution_field_row(idp)
    service_provider_row = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)

    assert rule_row == {
        "id": "okta:saml:account-resolution-rule:0oa_idp",
        "idp_id": "0oa_idp",
        "idp_name": "Example inbound SAML",
        "field_id": "okta:saml:account-resolution-field:0oa_idp:login",
        "expression_language": "cel",
        "expression_profile": ACCOUNT_RESOLUTION_PROFILE,
        "expression": (
            'account.fields.exists(field, field.name == "login" && '
            "assertion.email_match_values.exists(value, value in "
            "field.match_values))"
        ),
        "summary": ('Any assertion email value exactly matches account field "login"'),
    }
    assert field_row == {
        "id": "okta:saml:account-resolution-field:0oa_idp:login",
        "idp_id": "0oa_idp",
        "idp_name": "Example inbound SAML",
        "account_field_name": "login",
    }
    assert service_provider_row is not None
    assert service_provider_row["account_resolution_rule_id"] == rule_row["id"]
    assert service_provider_row["account_resolution_field_id"] == field_row["id"]
    assert service_provider_row["account_resolution_diagnostics"] == []

    rule = SamlAccountResolutionRule.model_validate(rule_row)
    field = SamlAccountResolutionField.model_validate(field_row)
    lookup = _SamlLookup()
    lookup.add_inbound_idp(idp)
    rule._lookup = lookup
    field._lookup = lookup
    assert list(rule.edges) == []
    assert list(field.edges) == []

    service_provider = _inbound_provider(
        idp,
        _SamlLookup(
            accounts=(
                ("00u_enabled", "ACTIVE", "alice@example.test"),
                ("00u_blocked", "SUSPENDED", "blocked@example.test"),
                ("00u_missing", None, None),
            )
        ),
    )
    edges = list(service_provider.edges)
    assert ek.SAML_HAS_ACCOUNT_RESOLUTION_RULE in {edge.kind for edge in edges}
    rule_fields = [
        edge for edge in edges if edge.kind == ek.SAML_USES_ACCOUNT_RESOLUTION_FIELD
    ]
    assert len(rule_fields) == 1
    assert rule_fields[0].start.value == rule.as_node.id
    assert rule_fields[0].end.value == field.as_node.id
    account_edges = [edge for edge in edges if edge.kind == ek.SAML_HAS_ACCOUNT]
    value_edges = [
        edge for edge in edges if edge.kind == ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE
    ]
    assert [edge.end.value for edge in account_edges] == [
        "00U_ENABLED",
        "00U_BLOCKED",
    ]
    assert [edge.properties.account_state for edge in account_edges] == [
        "enabled",
        "suspended",
    ]
    assert all(edge.properties.direct_binding is False for edge in account_edges)
    assert [edge.properties.canonical_match_values for edge in value_edges] == [
        ["alice@example.test"],
        ["blocked@example.test"],
    ]


def test_inbound_rule_candidates_do_not_overwrite_direct_account_binding():
    idp = _identity_provider(policy=_automatic_username_policy())
    service_provider_row = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)
    assert service_provider_row is not None

    direct_user = _idp_user(
        profile={
            "email": "alice@example.test",
            "subjectNameId": "alice",
            "subjectNameQualifier": "example.test",
        }
    )
    lookup = _SamlLookup(
        accounts=(
            _account_from_link(direct_user, login="alice@example.test"),
            ("00u_unlinked", "ACTIVE", "bob@example.test"),
            ("00u_blocked", "SUSPENDED", "blocked@example.test"),
        )
    )
    service_provider = _inbound_provider(idp, lookup)

    edges = [*service_provider.edges, *direct_user.edges]
    account_edges = [edge for edge in edges if edge.kind == ek.SAML_HAS_ACCOUNT]
    account_edge_keys = [
        (edge.start.value, edge.end.value, edge.kind) for edge in account_edges
    ]

    assert len(account_edge_keys) == len(set(account_edge_keys))
    assert {edge.end.value for edge in account_edges} == {
        "00U_OKTA_USER",
        "00U_UNLINKED",
        "00U_BLOCKED",
    }
    direct_account = next(
        edge for edge in account_edges if edge.end.value == "00U_OKTA_USER"
    )
    assert direct_account.properties.direct_binding is True
    assert direct_account.properties.direct_binding_source == (
        "GET /api/v1/idps/{idpId}/users"
    )
    assert {
        edge.start.value
        for edge in edges
        if edge.kind == ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE
    } == {"00U_OKTA_USER", "00U_UNLINKED", "00U_BLOCKED"}


def test_inbound_rule_without_account_values_is_retained_and_warns(caplog):
    idp = _identity_provider(policy=_automatic_username_policy())
    provider = _inbound_provider(idp)

    edges = list(provider.edges)

    assert ek.SAML_HAS_ACCOUNT_RESOLUTION_RULE in {edge.kind for edge in edges}
    assert not [edge for edge in edges if edge.kind == ek.SAML_HAS_ACCOUNT]
    assert (
        "rule_field_has_no_account_values for 0oa_idp: "
        "account field values were omitted"
    ) in caplog.text


def test_identical_saved_providers_emit_only_one_set_per_conversion(monkeypatch):
    idp = _identity_provider()
    stubs = _SamlLookup()
    stubs.add_inbound_idp(idp)
    lookup = OktaLookup(duckdb.connect(":memory:"))
    monkeypatch.setattr(lookup, "inbound_saml_evidence", stubs.inbound_saml_evidence)
    monkeypatch.setattr(lookup, "org_id", stubs.org_id)
    monkeypatch.setattr(
        lookup, "iter_user_saml_accounts", stubs.iter_user_saml_accounts
    )
    row = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)
    assert row is not None

    original = SamlServiceProvider.model_validate(row)
    identical = SamlServiceProvider.model_validate({**row, "_dlt_id": "other-id"})
    different = SamlServiceProvider.model_validate({**row, "idp_name": "Other name"})
    original._lookup = identical._lookup = different._lookup = lookup

    assert original.as_node is not None and list(original.edges)
    assert identical.as_node is None and list(identical.edges) == []
    assert different.as_node is None and list(different.edges) == []

    lookup.begin_inbound_conversion()
    rerun = SamlServiceProvider.model_validate(row)
    rerun._lookup = lookup
    assert rerun.as_node is not None and list(rerun.edges)


@pytest.mark.parametrize(
    ("change", "reason", "enabled", "expected_name"),
    [
        (
            {"idp_name": "different saved name"},
            "provider_conflicting_name",
            True,
            "0oa_idp",
        ),
        (
            {"idp_status": "INACTIVE", "enabled": False},
            "provider_conflicting_enablement",
            None,
            "Example inbound SAML",
        ),
    ],
)
def test_saved_provider_disagreement_preserves_only_agreed_proof(
    tmp_path,
    monkeypatch,
    caplog,
    change,
    reason,
    enabled,
    expected_name,
):
    idp = _identity_provider(policy=_automatic_username_policy())
    row = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)
    assert row is not None
    different = {**row, **change}
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    for name, rows in {
        "saml_service_providers": [row, different],
        "saml_trusted_issuers": [saml_trusted_issuer_row(idp, TEST_TENANT_DOMAIN)],
        "saml_account_resolution_rules": [saml_account_resolution_rule_row(idp)],
        "saml_account_resolution_fields": [saml_account_resolution_field_row(idp)],
        "saml_sp_assertion_consumer_services": saml_sp_acs_rows(idp),
    }.items():
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(rows))
        connection.execute(
            f"CREATE TABLE okta.{name} AS SELECT * FROM read_json_auto(?)", [str(path)]
        )
    saml_inbound_evidence(connection)
    lookup = OktaLookup(connection)
    stubs = _SamlLookup(accounts=(("00u_rule", "ACTIVE", "principal@example.test"),))
    monkeypatch.setattr(lookup, "org_id", stubs.org_id)
    monkeypatch.setattr(
        lookup, "iter_user_saml_accounts", stubs.iter_user_saml_accounts
    )

    provider = SamlServiceProvider.model_validate(different)
    duplicate = SamlServiceProvider.model_validate(row)
    provider._lookup = duplicate._lookup = lookup
    node = provider.as_node
    assert node.properties.name == expected_name
    assert node.properties.enabled is enabled
    assert node.properties.okta_account_resolution_diagnostics == [reason]
    assert caplog.text.count(f"{reason} for 0oa_idp") == 1
    assert "different saved name" not in caplog.text
    assert duplicate.as_node is None and list(duplicate.edges) == []
    kinds = {edge.kind for edge in provider.edges}
    assert {
        ek.SAML_TRUSTS_ISSUER,
        ek.SAML_HAS_ASSERTION_CONSUMER_SERVICE,
        ek.SAML_HAS_ACCOUNT_RESOLUTION_RULE,
        ek.SAML_USES_ACCOUNT_RESOLUTION_FIELD,
    } <= kinds
    assert (ek.SAML_HAS_ACCOUNT in kinds) is (enabled is True)
    assert (ek.SAML_HAS_ACCOUNT_RESOLUTION_VALUE in kinds) is (enabled is True)


def test_inbound_warnings_use_native_ids_without_assertion_values(caplog):
    idp_user = _idp_user()
    lookup = _SamlLookup(accounts=(_account_from_link(idp_user, status=None),))
    list(_inbound_provider(_identity_provider(), lookup).edges)

    provider = _inbound_provider(_identity_provider())
    evidence = provider._lookup.inbound_saml_evidence(provider.idp_id)
    provider._lookup.inbound_evidence[provider.idp_id] = replace(
        evidence,
        provider=replace(
            evidence.provider, diagnostics=("assertion-value-must-not-be-logged",)
        ),
    )
    provider.as_node

    assert "account_state_unknown for 00U_OKTA_USER" in caplog.text
    assert "unknown_account_resolution_diagnostic for 0oa_idp" in caplog.text
    assert "assertion-value-must-not-be-logged" not in caplog.text
    assert "alice@example.test" not in caplog.text


def test_inbound_conflicting_route_is_omitted_without_losing_other_facts(caplog):
    idp = _identity_provider()
    provider = _inbound_provider(idp)
    evidence = provider._lookup.inbound_saml_evidence(idp.id)
    duplicate = json.loads(evidence.routes[0])
    duplicate["id"] = "second-route"
    duplicate["index"] = 9
    independent = {
        **duplicate,
        "id": "independent-route",
        "acs_url": "https://example.test/known",
    }
    provider._lookup.inbound_evidence[idp.id] = replace(
        evidence,
        routes=(*evidence.routes, json.dumps(duplicate), json.dumps(independent)),
        provider=replace(
            evidence.provider,
            route_ids=evidence.provider.route_ids
            | {duplicate["id"], independent["id"]},
        ),
    )

    node = provider.as_node
    edges = list(provider.edges)
    kinds = {edge.kind for edge in edges}

    assert (
        "route_omitted_conflicting_properties"
        in node.properties.okta_account_resolution_diagnostics
    )
    assert "route_omitted_conflicting_properties for okta:saml:sp-acs:" in caplog.text
    assert [
        edge.end.value
        for edge in edges
        if edge.kind == ek.SAML_HAS_ASSERTION_CONSUMER_SERVICE
    ] == [shared_acs_id(independent["acs_url"], independent["sp_entity_id"])]
    assert {ek.SAML_IMPLEMENTS, ek.SAML_TRUSTS_ISSUER} <= kinds


@pytest.mark.parametrize("field", ["acs_url", "sp_entity_id"])
def test_blank_inbound_route_has_no_node_or_edge(field, caplog):
    idp = _identity_provider()
    provider = _inbound_provider(idp)
    evidence = provider._lookup.inbound_saml_evidence(idp.id)
    row = json.loads(evidence.routes[0])
    row[field] = "  "
    provider._lookup.inbound_evidence[idp.id] = replace(
        evidence, routes=(json.dumps(row),)
    )
    route = SamlServiceProviderAssertionConsumerService.model_validate(row)
    route._lookup = provider._lookup

    assert route.as_node is None
    assert (
        "route_omitted_blank_endpoint"
        in provider.as_node.properties.okta_account_resolution_diagnostics
    )
    assert ek.SAML_HAS_ASSERTION_CONSUMER_SERVICE not in {
        edge.kind for edge in provider.edges
    }
    assert f"route_omitted_blank_endpoint for {row['id']}" in caplog.text


@pytest.mark.parametrize(
    ("change", "code", "omitted_kind"),
    [
        (
            {"row_count": 0, "issuer": None, "rule_expression": None, "routes": ()},
            "provider_evidence_missing_row",
            ek.SAML_TRUSTS_ISSUER,
        ),
        (
            {"row_count": 2, "issuer": None, "issuer_conflicts": True},
            "issuer_omitted_conflicting_rows",
            ek.SAML_TRUSTS_ISSUER,
        ),
        ({"issuer": None}, "issuer_omitted_missing_row", ek.SAML_TRUSTS_ISSUER),
        (
            {"routes": ()},
            "route_omitted_missing_row",
            ek.SAML_HAS_ASSERTION_CONSUMER_SERVICE,
        ),
        (
            {"rule_expression": None},
            "rule_omitted_missing_row",
            ek.SAML_HAS_ACCOUNT_RESOLUTION_RULE,
        ),
        (
            {"rule_expression": "expression-value-must-not-be-logged"},
            "rule_omitted_unknown_expression",
            ek.SAML_HAS_ACCOUNT_RESOLUTION_RULE,
        ),
        (
            {"rule_field_proven": False},
            "rule_omitted_missing_field_row",
            ek.SAML_HAS_ACCOUNT_RESOLUTION_RULE,
        ),
    ],
)
def test_inbound_provider_omits_only_unproved_facts(change, code, omitted_kind, caplog):
    idp = _identity_provider(policy=_automatic_username_policy())
    provider = _inbound_provider(idp)
    lookup = provider._lookup
    lookup.inbound_evidence[idp.id] = replace(
        lookup.inbound_saml_evidence(idp.id), **change
    )

    node = provider.as_node
    kinds = {edge.kind for edge in provider.edges}
    assert code in node.properties.okta_account_resolution_diagnostics
    assert caplog.text.count(f"{code} for ") == 1
    assert "expression-value-must-not-be-logged" not in caplog.text
    assert ek.SAML_IMPLEMENTS in kinds
    assert omitted_kind not in kinds
    if lookup.inbound_evidence[idp.id].row_count:
        supported = {
            ek.SAML_TRUSTS_ISSUER,
            ek.SAML_HAS_ASSERTION_CONSUMER_SERVICE,
            ek.SAML_HAS_ACCOUNT_RESOLUTION_RULE,
        }
        assert supported - {omitted_kind} <= kinds

    if (
        omitted_kind == ek.SAML_HAS_ACCOUNT_RESOLUTION_RULE
        or not lookup.inbound_evidence[idp.id].row_count
    ):
        rule = SamlAccountResolutionRule.model_validate(
            saml_account_resolution_rule_row(idp)
        )
        if "rule_expression" in change and change["rule_expression"] is not None:
            rule.expression = change["rule_expression"]
        field = SamlAccountResolutionField.model_validate(
            saml_account_resolution_field_row(idp)
        )
        rule._lookup = field._lookup = lookup
        assert rule.as_node is None and field.as_node is None
        assert list(rule.edges) == []


def test_inbound_subject_nameid_policy_uses_route_scoped_exact_values():
    row = saml_account_resolution_rule_row(
        _identity_provider(policy=_automatic_username_policy("saml.subjectNameId"))
    )

    assert row is not None
    assert "assertion.scoped_exact_match_values" in row["expression"]
    assert row["summary"] == (
        'Any assertion route-scoped exact value exactly matches account field "login"'
    )


def test_incomplete_or_conflicting_inbound_policy_fails_closed_with_diagnostic():
    invalid_policies = [
        None,
        _automatic_username_policy("idpuser.unsupported"),
        {
            **_automatic_username_policy(),
            "accountLink": {"action": "DISABLED", "filter": None},
        },
        {
            **_automatic_username_policy(),
            "subject": {
                **_automatic_username_policy()["subject"],
                "matchType": "USERNAME_OR_EMAIL",
            },
        },
        {
            **_automatic_username_policy(),
            "subject": {
                **_automatic_username_policy()["subject"],
                "filter": "^.+@example.test$",
            },
        },
        {
            **_automatic_username_policy(),
            "transformedUsernameMatchingEnabled": True,
        },
    ]

    for policy in invalid_policies:
        idp = _identity_provider(policy=policy)
        service_provider = saml_service_provider_row(idp, TEST_TENANT_DOMAIN)

        assert saml_account_resolution_rule_row(idp) is None
        assert saml_account_resolution_field_row(idp) is None
        assert service_provider is not None
        assert service_provider["account_resolution_rule_id"] is None
        assert service_provider["account_resolution_diagnostics"]


def test_direct_idp_user_binding_uses_authoritative_okta_lifecycle_state():
    expected = {
        "ACTIVE": "enabled",
        "SUSPENDED": "suspended",
        "DEPROVISIONED": "deprovisioned",
        "LOCKED_OUT": "login_blocked",
        "PASSWORD_EXPIRED": "unknown",
        None: "unknown",
    }

    for native_status, normalized_status in expected.items():
        idp_user = _idp_user()
        lookup = _SamlLookup(
            accounts=(_account_from_link(idp_user, status=native_status),)
        )
        provider = _inbound_provider(_identity_provider(), lookup)
        account = next(
            edge for edge in provider.edges if edge.kind == ek.SAML_HAS_ACCOUNT
        )

        assert normalize_okta_account_state(native_status) == normalized_status
        assert account.properties.account_state == normalized_status
        assert account.properties.direct_binding is True
        assert account.properties.direct_binding_source == (
            "GET /api/v1/idps/{idpId}/users"
        )


URI_NAME_FORMAT = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
ADMIN_PAIR = "arn:aws:iam::1:role/admin,arn:aws:iam::1:saml-provider/okta"
OPS_PAIR = "arn:aws:iam::2:role/ops,arn:aws:iam::2:saml-provider/okta"
ROLE_TESTS = [
    f'isMemberOfGroupName("Admins") ? "{ADMIN_PAIR}" : null',
    f'isMemberOfGroup("00g_ops") ? "{OPS_PAIR}" : null',
]


def _role_mapping_row(values: list[str]) -> dict:
    app = _application(
        settings={
            "app": {},
            "signOn": {
                "attributeStatements": [
                    {
                        "type": "EXPRESSION",
                        "name": "https://aws.amazon.com/SAML/Attributes/Role",
                        "namespace": URI_NAME_FORMAT,
                        "values": values,
                    }
                ]
            },
        }
    )
    (row,) = saml_claim_mapping_rows(app)
    return row


def _role_application_user(
    values: list[str],
    groups: list[tuple[str, str, int]],
    memberships: list[tuple[str, str]],
) -> ApplicationUser:
    """Build a user whose Role attribute is evaluated by a real lookup."""

    row = _role_mapping_row(values)
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    connection.execute(
        "CREATE TABLE okta.users (id VARCHAR, status VARCHAR, profile JSON)"
    )
    connection.execute(
        "INSERT INTO okta.users VALUES ('00u_saml_user', 'ACTIVE', '{}')"
    )
    connection.execute(
        "CREATE TABLE okta.groups (id VARCHAR, profile JSON, _embedded JSON)"
    )
    connection.executemany(
        "INSERT INTO okta.groups VALUES (?, ?, ?)",
        [
            (
                group_id,
                json.dumps({"name": name}),
                json.dumps({"stats": {"usersCount": count}}),
            )
            for group_id, name, count in groups
        ],
    )
    connection.execute(
        "CREATE TABLE okta.group_memberships (id VARCHAR, group_id VARCHAR)"
    )
    connection.executemany(
        "INSERT INTO okta.group_memberships VALUES (?, ?)", memberships
    )
    connection.execute(
        """
        CREATE TABLE okta.saml_claim_mappings (
            id VARCHAR, app_id VARCHAR, claim_name VARCHAR, mapping_type VARCHAR,
            claim_type VARCHAR, expression VARCHAR, name_format VARCHAR
        )
        """
    )
    connection.execute(
        "INSERT INTO okta.saml_claim_mappings VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            row[key]
            for key in (
                "id",
                "app_id",
                "claim_name",
                "mapping_type",
                "claim_type",
                "expression",
                "name_format",
            )
        ],
    )
    user = _application_user(app_status="ACTIVE")
    user._lookup = OktaLookup(connection)
    return user


def _role_claim(user: ApplicationUser):
    (edge,) = [e for e in user.edges if e.kind == ek.SAML_HAS_CLAIM_VALUE]
    return edge.properties


def test_group_expression_parser_retains_form_and_clause_values() -> None:
    scalar = parse_group_tests('isMemberOfGroupName("Admins") ? "x" : null')
    listed = parse_group_tests('isMemberOfGroupName("Admins") ? {"x", "y"} : {}')

    assert scalar is not None and (scalar.form, scalar.tests[0].values) == (
        "string",
        ("x",),
    )
    assert listed is not None and listed.form == "list"
    assert len(listed.tests) == 1 and listed.tests[0].values == ("x", "y")


ADMINS = ("00g_admin", "Admins", 1)
OPS = ("00g_ops", "Ops", 1)
BOTH = [("00u_saml_user", "00g_admin"), ("00u_saml_user", "00g_ops")]
NEITHER = [("00u_other", "00g_admin"), ("00u_other", "00g_ops")]
ADMIN_ONLY = [BOTH[0], NEITHER[1]]
ROLE_LIST_TESTS = [
    f'isMemberOfGroupName("Admins") ? {{"{ADMIN_PAIR}"}} : {{}}',
    f'isMemberOfGroup("00g_ops") ? {{"{OPS_PAIR}"}} : {{}}',
]
EMPTY_ROLE_REASON = "okta_null_clause_gives_empty_value"


@pytest.mark.parametrize(
    ("values", "groups", "memberships", "expected", "incomplete", "reason"),
    [
        pytest.param(ROLE_TESTS, [ADMINS, OPS], BOTH, [ADMIN_PAIR, OPS_PAIR], False, None, id="two groups"),
        pytest.param(ROLE_TESTS, [ADMINS, OPS], ADMIN_ONLY, [ADMIN_PAIR], True, EMPTY_ROLE_REASON, id="one role group"),
        pytest.param(ROLE_TESTS, [ADMINS, OPS], NEITHER, [], True, EMPTY_ROLE_REASON, id="no role group"),
        pytest.param(ROLE_LIST_TESTS, [ADMINS, OPS], BOTH, [ADMIN_PAIR, OPS_PAIR], False, None, id="list two groups"),
        pytest.param(ROLE_LIST_TESTS, [ADMINS, OPS], ADMIN_ONLY, [ADMIN_PAIR], False, None, id="list one group"),
        pytest.param(ROLE_LIST_TESTS, [ADMINS, OPS], NEITHER, [], False, None, id="list no groups"),
        pytest.param(
            [f'isMemberOfGroupName("Admins") ? "{ADMIN_PAIR}" : isMemberOfGroup("00g_ops") ? "{OPS_PAIR}" : null'],
            [ADMINS, OPS], BOTH, [], True, None, id="first match wins chain",
        ),
        pytest.param(ROLE_TESTS, [ADMINS, ("00g_admin2", "Admins", 0), OPS], BOTH, [], True, None, id="two groups share a name"),
        pytest.param(ROLE_TESTS, [ADMINS, ("00g_ops", "Ops", 2)], BOTH, [], True, None, id="true then unknown"),
        pytest.param(ROLE_TESTS, [ADMINS, ("00g_ops", "Ops", 2)], NEITHER, [], True, None, id="false then unknown"),
        pytest.param([f'isMemberOfGroupName("ΟΔΟΣ") ? "{ADMIN_PAIR}" : null'], [("00g_gr", "ΟΔΟΣ", 1)], [("00u_saml_user", "00g_gr")], [ADMIN_PAIR], False, None, id="non-ASCII group name"),
        pytest.param(ROLE_TESTS, [ADMINS, OPS, OPS], BOTH, [], True, None, id="repeated group id"),
        pytest.param([f'"{ADMIN_PAIR}"'], [ADMINS], [("00u_other", "00g_admin")], [ADMIN_PAIR], False, None, id="fixed value for every eligible user"),
        pytest.param(
            [f'isMemberOfGroupName("Admins") ? {{"{ADMIN_PAIR}", "{OPS_PAIR}"}} : {{}}'],
            [ADMINS], BOTH, [ADMIN_PAIR, OPS_PAIR], False, None, id="group value list",
        ),
        pytest.param(
            [f'isMemberOfGroupName("Admins") ? {{"{ADMIN_PAIR}", "{OPS_PAIR}"}} : {{}}'],
            [ADMINS, ("00g_admin2", "Admins", 0)],
            [("00u_saml_user", "00g_admin")], [], True, None,
            id="group value list membership unknown",
        ),
    ],
)  # fmt: skip
def test_role_expression_values_follow_group_membership(
    values, groups, memberships, expected, incomplete, reason
) -> None:
    user = _role_application_user(values, groups, memberships)

    claim = _role_claim(user)

    assert claim.match_values == expected
    assert claim.canonical_match_values == ([] if reason else expected)
    assert claim.unsafe_match_values == (expected if reason else [])
    assert claim.incomplete is incomplete
    assert claim.incomplete_reason == reason


def test_native_namespace_is_kept_as_the_attribute_name_format() -> None:
    row = _role_mapping_row(ROLE_TESTS)

    assert row["name_format"] == URI_NAME_FORMAT
    assert row["name_format_was_omitted"] is False


@pytest.mark.parametrize(
    "expression",
    [
        'isMemberOfAnyGroup("00g_a", "00g_b") ? "x" : null',
        'isMemberOfGroupNameStartsWith("Ad") ? "x" : null',
        'isMemberOfGroupName("A") && isMemberOfGroupName("B") ? "x" : null',
        'isMemberOfGroupName("A") ? "x" : "y"',
        'isMemberOfGroupName("A") ? "x" : null, user.department',
        'isMemberOfGroupName("A") ? {"x"} : null',
        'isMemberOfGroupName("A") ? "x" : null,isMemberOfGroup("00g_b") ? {"y"} : {}',
        '"x" + user.login',
        'String.toUpperCase("x")',
    ],
)
def test_group_expression_matcher_refuses_other_forms(expression: str) -> None:
    assert parse_group_tests(expression) is None
    assert parse_fixed_value(expression) is None


AWS_PROVIDER = "arn:aws:iam::123456789012:saml-provider/Okta"
AWS_ROLE_ATTRIBUTE = "https://aws.amazon.com/SAML/Attributes/Role"
DEFAULT_GROUP_FILTER = r"^aws\#\S+\#(?{{role}}[\w\-]+)\#(?{{accountid}}\d+)$"
DOCUMENTED_GROUP_FILTER = r"aws_(?{{accountid}}\d+)_(?{{role}}[a-zA-Z0-9+=,.@\-_]+)"
DEFAULT_ROLE_VALUE_PATTERN = (
    "arn:aws:iam::${accountid}:saml-provider/Okta,"
    "arn:aws:iam::${accountid}:role/${role}"
)


def _aws_pair(role: str) -> str:
    return f"{AWS_PROVIDER},arn:aws:iam::123456789012:role/{role}"


def _aws_swapped_pair(role: str) -> str:
    return f"arn:aws:iam::123456789012:role/{role},{AWS_PROVIDER}"


def _aws_settings(**native) -> AwsFederationSettings:
    return AwsFederationSettings.from_app_settings(
        {"identityProviderArn": AWS_PROVIDER, **native}
    )


@pytest.mark.parametrize(
    ("join_all_roles", "expected"),
    [(False, ["Role1", "Role2"]), (True, ["Role1", "Role2", "RoleA", "RoleB"])],
)
def test_aws_join_all_roles_follows_the_okta_example(join_all_roles, expected) -> None:
    sources = AwsRoleSources(
        _aws_settings(joinAllRoles=join_all_roles),
        AwsUserGroups(assigned=(GroupAssignment("00g_a", None, ("RoleA", "RoleB")),)),
    )

    value = role_value({"samlRoles": ["Role1", "Role2"]}, sources)

    assert value.match_values == tuple(_aws_pair(role) for role in expected)
    assert value.reason is IncompleteReason.ROLE_PAIR_RULE_UNPROVEN


@pytest.mark.parametrize(
    ("profile", "native", "member", "values", "reason"),
    [
        pytest.param({"samlRoles": [], "role": "Role1"}, {}, True, ["Role1"], "role_pair_rule_unproven", id="role is the fallback"),
        pytest.param({"samlRoles": [" "], "role": "Role1"}, {}, True, ["Role1"], "role_pair_rule_unproven", id="blank SAML roles fall back to role"),
        pytest.param({"role": "Role1"}, {"identityProviderArn": AWS_PROVIDER + ",b"}, True, [], "identity_provider_arn_unusable", id="comma in provider name"),
        pytest.param({"role": "Role1"}, {"identityProviderArn": None}, True, [], "identity_provider_arn_unusable", id="no provider ARN"),
        pytest.param({"samlRoles": ["123456789012:Role1"]}, {}, True, [], "role_name_not_plain", id="connected accounts form"),
        pytest.param({}, {"joinAllRoles": True}, None, [], "group_membership_incomplete", id="membership unproven"),
        pytest.param({"role": "Role1"}, {"joinAllRoles": True}, True, ["Role1"], "group_role_default_unproven", id="group role without SAML roles"),
        pytest.param({}, {}, True, [], None, id="no roles is known"),
    ],
)  # fmt: skip
def test_aws_assignment_roles_are_incomplete_where_okta_is_silent(
    profile, native, member, values, reason
) -> None:
    groups = (
        AwsUserGroups(assigned=(GroupAssignment("00g_a", "RoleG", ()),))
        if member
        else AwsUserGroups(assigned_unproven=True)
    )

    value = role_value(profile, AwsRoleSources(_aws_settings(**native), groups))

    assert value.match_values == tuple(_aws_pair(role) for role in values)
    assert value.reason == reason


def _plan(settings: AwsFederationSettings, groups: list[GroupRef], app_names=()):
    """Run the Group Filter in DuckDB over these groups, as `preproc` does."""

    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    connection.execute(
        "CREATE TABLE okta.groups (id VARCHAR, profile JSON, type VARCHAR, source JSON)"
    )
    connection.execute("CREATE TABLE okta.applications (id VARCHAR, name VARCHAR)")
    for group in groups:
        source = {"id": f"0oa_{group.source_app_name}"}
        connection.execute(
            "INSERT INTO okta.groups VALUES (?, ?, ?, ?)",
            [
                group.id,
                json.dumps({"name": group.name}),
                group.type,
                json.dumps(source) if group.source_app_name else None,
            ],
        )
        if group.source_app_name:
            connection.execute(
                "INSERT INTO okta.applications VALUES (?, ?)",
                [source["id"], group.source_app_name],
            )
    return plan_group_mapping(
        settings,
        frozenset(app_names),
        partial(group_filter_matches, connection, "okta"),
    )


def _mapped_role_value(
    group_filter: str,
    group_names: list[str],
    pattern: str = DEFAULT_ROLE_VALUE_PATTERN,
    profile: dict | None = None,
    assigned: bool = True,
    **native,
):
    settings = _aws_settings(
        useGroupMapping=True,
        appFilter="okta",
        groupFilter=group_filter,
        roleValuePattern=pattern,
        **native,
    )
    groups = [
        GroupRef(f"00g_{index}", name, "OKTA_GROUP", None)
        for index, name in enumerate(group_names)
    ]
    plan = _plan(settings, groups)
    mapped = tuple(replace(group, assigned=assigned) for group in plan.groups)
    user_groups = AwsUserGroups(mapped=mapped, mapping_reason=plan.reason)
    return plan, role_value(profile, AwsRoleSources(settings, user_groups))


SWAPPED_PATTERN = (
    "arn:aws:iam::${accountid}:role/${role},"
    "arn:aws:iam::${accountid}:saml-provider/Okta"
)


@pytest.mark.parametrize(
    ("group_filter", "group_name", "pattern", "expected", "reason"),
    [
        pytest.param(DEFAULT_GROUP_FILTER, "aws#prod#Admin#123456789012", DEFAULT_ROLE_VALUE_PATTERN, [_aws_pair("Admin")], None, id="default expression"),
        pytest.param(DOCUMENTED_GROUP_FILTER, "aws_123456789012_Dev", DEFAULT_ROLE_VALUE_PATTERN, [_aws_pair("Dev")], None, id="documented second expression"),
        pytest.param(DOCUMENTED_GROUP_FILTER, "aws_123456789012_Dev", SWAPPED_PATTERN, [_aws_swapped_pair("Dev")], None, id="role ARN first"),
        pytest.param(DEFAULT_GROUP_FILTER, "other", DEFAULT_ROLE_VALUE_PATTERN, [], None, id="no match is known"),
        pytest.param(r"(?{{role}}\w+)|(?{{accountid}}\d+)", "Admin", DEFAULT_ROLE_VALUE_PATTERN, [], "group_filter_match_unproven", id="a branch leaves a named group unset"),
        pytest.param(DEFAULT_GROUP_FILTER, "aws#prod#Admin#١٢٣٤٥٦٧٨٩٠١٢", DEFAULT_ROLE_VALUE_PATTERN, [], None, id="Java \\d is ASCII only"),
        pytest.param(DOCUMENTED_GROUP_FILTER, "x-aws_123456789012_Dev", DEFAULT_ROLE_VALUE_PATTERN, [], "group_filter_match_unproven", id="full and part disagree"),
        pytest.param(DEFAULT_GROUP_FILTER, "AWS#prod#Admin#123456789012", DEFAULT_ROLE_VALUE_PATTERN, [], "group_filter_match_unproven", id="case disagrees"),
        pytest.param(DOCUMENTED_GROUP_FILTER, "aws_123456789012_Dev,Ops", DEFAULT_ROLE_VALUE_PATTERN, [], "role_value_pattern_unsupported", id="comma breaks the two ARNs"),
        pytest.param(DEFAULT_GROUP_FILTER, "aws#prod#Admin#123456789012", "arn:aws:iam::${accountid}:role/Fixed", [], "role_value_pattern_unsupported", id="pattern without role or provider"),
        pytest.param(r"^(?{{role}}\S+)#(?{{accountid}}\d+)$", "a\x0bb#123456789012", DEFAULT_ROLE_VALUE_PATTERN, [], None, id="Java \\S does not match a vertical tab"),
        pytest.param(DEFAULT_GROUP_FILTER, "aws#prod#Admin#123456789012\n", DEFAULT_ROLE_VALUE_PATTERN, [], "group_filter_match_unproven", id="Java $ matches before a final line end"),
        pytest.param(DEFAULT_GROUP_FILTER, "aws#prod#\u212aAdmin#123456789012", DEFAULT_ROLE_VALUE_PATTERN, [], "group_filter_match_unproven", id="RE2 folds the Kelvin sign with k"),
        pytest.param(r"x(?{{role}}[^a]+)#(?{{accountid}}\d+)", "xA#123456789012", DEFAULT_ROLE_VALUE_PATTERN, [], "group_filter_match_unproven", id="negated class is case-folded"),
        pytest.param(r"it's\\(?{{role}}\w+)#(?{{accountid}}\d+)", "it's\\Admin#123456789012", DEFAULT_ROLE_VALUE_PATTERN, [_aws_pair("Admin")], None, id="quote and backslash are data"),
    ],
)  # fmt: skip
def test_aws_group_mapping_follows_the_group_filter_and_pattern(
    group_filter, group_name, pattern, expected, reason
) -> None:
    _, value = _mapped_role_value(group_filter, [group_name], pattern)

    assert (value.match_values, value.reason) == (tuple(expected), reason)


@pytest.mark.parametrize(
    "group_filter",
    [
        r".*(?{{role}}\w+)(?{{accountid}}\d+)",  # any character
        r"(?=a)(?{{role}}\w+)(?{{accountid}}\d+)",  # lookahead
        r"\b(?{{role}}\w+)(?{{accountid}}\d+)",  # word boundary
        r"(?{{role}}[[:alpha:]]+)(?{{accountid}}\d+)",  # POSIX class
        r"(?{{role}}\w+?)(?{{accountid}}\d+)",  # lazy quantifier
        r"(?i)(?{{role}}\w+)(?{{accountid}}\d+)",  # inline flag
        r"(?{{role}}\w+)",  # no account ID group
        r"(?{{role}}\w+)(?{{role}}\w+)(?{{accountid}}\d+)",  # role group twice
        r"\(?P<role>\w+\)(?{{accountid}}\d+)",  # literal text, no named group
        r"^(?{{role}}(\w+)+)#(?{{accountid}}\d+)$",  # nested quantifier
        r"^(?{{role}}(\w|\d)+)#(?{{accountid}}\d+)$",  # alternative in a quantified group
        r"(?{{role}}[\w--a]+)(?{{accountid}}\d+)",  # doubled class operator
        r"(?{{role}}[\w||a]+)(?{{accountid}}\d+)",
        r"(?{{role}}[a-\w]+)(?{{accountid}}\d+)",  # range to a set escape
        r"(?{{role}}[\d-z]+)(?{{accountid}}\d+)",
        r"(?{{role}}[x-\d]+)(?{{accountid}}\d+)",
        r"(?{{role}}(x){1000})(?{{accountid}}\d+)",  # repeat count over 3 digits
        "(" * 9 + r"(?{{role}}\w+)" + ")" * 9 + r"(?{{accountid}}\d+)",  # nesting
        r"(?{{role}}\w+)" + "a" * 600 + r"(?{{accountid}}\d+)",  # length
        r"(?{{role}}\w+)é(?{{accountid}}\d+)",  # RE2 folds all Unicode letters
        r"(?{{role}}\w+\€)(?{{accountid}}\d+)",  # escaped non-ASCII
        r"((?{{role}}\w+)(?{{accountid}}\d+)",  # group not closed
        r"(?{{role}}\w+)(?{{accountid}}\d{3,1})",  # DuckDB rejects the repeat
    ],
)
def test_aws_group_filter_syntax_outside_the_shared_subset_is_unsupported(
    group_filter,
) -> None:
    plan, value = _mapped_role_value(group_filter, ["a" * 40 + "!"])

    assert plan.reason is IncompleteReason.GROUP_FILTER_UNSUPPORTED
    assert (value.match_values, value.reason) == (
        (),
        IncompleteReason.GROUP_FILTER_UNSUPPORTED,
    )


def test_aws_roles_on_assignment_and_group_mapping_together_are_incomplete() -> None:
    _, value = _mapped_role_value(
        DEFAULT_GROUP_FILTER,
        ["aws#prod#Admin#123456789012"],
        profile={"samlRoles": ["Role1"]},
    )

    assert value.match_values == (_aws_pair("Role1"), _aws_pair("Admin"))
    assert value.reason is IncompleteReason.ROLE_SOURCE_PRECEDENCE_UNPROVEN


def test_aws_group_without_an_assignment_gives_an_incomplete_value() -> None:
    _, value = _mapped_role_value(
        DEFAULT_GROUP_FILTER, ["aws#prod#Admin#123456789012"], assigned=False
    )

    assert value.match_values == (_aws_pair("Admin"),)
    assert value.reason is IncompleteReason.GROUP_MAPPING_SCOPE_UNPROVEN


@pytest.mark.parametrize(
    ("app_filter", "group_type", "source_app", "expected"),
    [
        ("okta", "OKTA_GROUP", None, ("ok", None)),
        ("okta", "APP_GROUP", "active_directory", ("skip", None)),
        ("okta", "BUILT_IN", None, ("skip", "app_filter_unmapped")),
        ("active_directory", "APP_GROUP", "active_directory", ("ok", None)),
        ("active_directory", "OKTA_GROUP", None, ("skip", None)),
        ("active_directory", "APP_GROUP", None, ("skip", "app_filter_unmapped")),
        (None, "OKTA_GROUP", None, ("skip", "app_filter_empty_unproven")),
        ("no_such_app", "OKTA_GROUP", None, ("skip", "app_filter_unmapped")),
    ],
)
def test_aws_app_filter_decides_which_groups_are_tested(
    app_filter, group_type, source_app, expected
) -> None:
    settings = _aws_settings(
        useGroupMapping=True,
        appFilter=app_filter,
        groupFilter=r"(?{{role}}\w+)#(?{{accountid}}\d+)",
        roleValuePattern=DEFAULT_ROLE_VALUE_PATTERN,
    )
    group = GroupRef("00g_1", "Admin#123456789012", group_type, source_app)
    plan = _plan(settings, [group], {"active_directory"})

    mapped = tuple(replace(found, assigned=True) for found in plan.groups)
    groups = AwsUserGroups(mapped=mapped, mapping_reason=plan.reason)
    value = role_value({}, AwsRoleSources(settings, groups))

    expect_value, reason = expected
    assert bool(value.match_values) is (expect_value == "ok")
    assert value.reason == reason


def _aws_user(
    native: dict,
    statements: list[dict] | None = None,
    profile: dict | None = None,
    groups: tuple[tuple[str, str], ...] = (),
    memberships: tuple[str, ...] = (),
    assignment_profiles: tuple[tuple[str, dict], ...] = (),
    other_members: tuple[str, ...] = (),
    reported: dict[str, int | None] | None = None,
    omit: tuple[str, ...] = (),
) -> ApplicationUser:
    """Build a user of an amazon_aws app whose lookup is a real DuckDB schema.

    The `preproc` transform runs over the tables. Each group reports one member
    unless `reported` says otherwise (None is no count). `other_members` are
    groups of another user. `omit` names tables, or `groups.source`, that DLT
    did not write.
    """

    app_settings = {"identityProviderArn": AWS_PROVIDER, **native}
    rows = saml_claim_mapping_rows(
        _application(
            name="amazon_aws",
            settings={
                "app": app_settings,
                "signOn": {"attributeStatements": statements or []},
            },
        )
    )
    connection = duckdb.connect(":memory:")
    connection.execute("CREATE SCHEMA okta")
    for ddl in (
        "users (id VARCHAR, status VARCHAR, profile JSON)",
        "groups (id VARCHAR, profile JSON, _embedded JSON, type VARCHAR"
        + ("" if "groups.source" in omit else ", source JSON")
        + ")",
        "group_memberships (id VARCHAR, group_id VARCHAR)",
        "applications (id VARCHAR, name VARCHAR, settings JSON)",
        "application_users (id VARCHAR, app_id VARCHAR)",
        "group_assigned_apps (id VARCHAR, group_id VARCHAR, assignment_profile JSON)",
        "saml_claim_mappings (id VARCHAR, app_id VARCHAR, claim_name VARCHAR, mapping_type VARCHAR, claim_type VARCHAR, mapping_origin VARCHAR, expression VARCHAR)",
    ):
        if ddl.split()[0] not in omit:
            connection.execute(f"CREATE TABLE okta.{ddl}")
    connection.execute(
        "INSERT INTO okta.users VALUES ('00u_saml_user', 'ACTIVE', '{}')"
    )
    connection.execute(
        "INSERT INTO okta.applications VALUES ('0oa_saml', 'amazon_aws', ?)",
        [json.dumps({"app": app_settings})],
    )
    connection.execute(
        "INSERT INTO okta.application_users VALUES ('00u_saml_user', '0oa_saml')"
    )
    for group_id, name in groups:
        count = (reported or {}).get(group_id, 1)
        connection.execute(
            "INSERT INTO okta.groups VALUES (?, ?, ?, 'OKTA_GROUP'"
            + ("" if "groups.source" in omit else ", NULL")
            + ")",
            [
                group_id,
                json.dumps({"name": name}),
                json.dumps({"stats": {} if count is None else {"usersCount": count}}),
            ],
        )
    if "group_memberships" not in omit:
        for group_id in memberships:
            connection.execute(
                "INSERT INTO okta.group_memberships VALUES ('00u_saml_user', ?)",
                [group_id],
            )
        for group_id in other_members:
            connection.execute(
                "INSERT INTO okta.group_memberships VALUES ('00u_other', ?)", [group_id]
            )
    if "group_assigned_apps" not in omit:
        for group_id, assignment_profile in assignment_profiles:
            connection.execute(
                "INSERT INTO okta.group_assigned_apps VALUES ('0oa_saml', ?, ?)",
                [group_id, json.dumps(assignment_profile)],
            )
    for row in rows:
        connection.execute(
            "INSERT INTO okta.saml_claim_mappings VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                row[key]
                for key in (
                    "id",
                    "app_id",
                    "claim_name",
                    "mapping_type",
                    "claim_type",
                    "mapping_origin",
                    "expression",
                )
            ],
        )
    aws_role_sources(connection)
    user = _application_user(
        app_name="amazon_aws",
        app_status="ACTIVE",
        app_settings=app_settings,
        profile=profile or {},
    )
    user._lookup = OktaLookup(connection)
    return user


def _claims_by_name(user: ApplicationUser) -> dict[str, Any]:
    mapping_names = {
        row["id"].upper(): row["claim_name"]
        for row in user._lookup.saml_claim_mappings("0oa_saml")
    }
    return {
        mapping_names[edge.end.value.upper()]: edge.properties
        for edge in user.edges
        if edge.kind == ek.SAML_HAS_CLAIM_VALUE
    }


def test_aws_application_emits_role_and_incomplete_role_session_name() -> None:
    user = _aws_user(
        {
            "useGroupMapping": True,
            "appFilter": "okta",
            "groupFilter": DEFAULT_GROUP_FILTER,
            "roleValuePattern": DEFAULT_ROLE_VALUE_PATTERN,
        },
        groups=(("00g_aws", "aws#prod#Admin#123456789012"),),
        memberships=("00g_aws",),
        assignment_profiles=(("00g_aws", {}),),
    )

    claims = _claims_by_name(user)

    role = claims[AWS_ROLE_ATTRIBUTE]
    assert role.match_values == [
        "arn:aws:iam::123456789012:saml-provider/Okta,"
        "arn:aws:iam::123456789012:role/Admin"
    ]
    assert (role.incomplete, role.incomplete_reason) == (False, None)
    session_name = claims[AWS_ROLE_ATTRIBUTE + "SessionName"]
    assert (session_name.match_values, session_name.incomplete) == ([], True)
    assert session_name.incomplete_reason == "role_session_name_source_unproven"


def test_aws_custom_role_statement_conflicts_with_the_application_settings() -> None:
    statement = {
        "type": "EXPRESSION",
        "name": AWS_ROLE_ATTRIBUTE,
        "values": [f'"{_aws_pair("Custom")}"'],
    }
    user = _aws_user({}, statements=[statement], profile={"role": "Role1"})

    role = _claims_by_name(user)[AWS_ROLE_ATTRIBUTE]

    assert role.match_values == [_aws_pair("Custom"), _aws_pair("Role1")]
    assert (role.incomplete, role.incomplete_reason) == (True, "role_source_conflict")
    role_mappings = [
        row
        for row in user._lookup.saml_claim_mappings("0oa_saml")
        if row["claim_name"] == AWS_ROLE_ATTRIBUTE
    ]
    assert len(role_mappings) == 1


def test_aws_custom_role_session_name_statement_is_incomplete() -> None:
    statement = {
        "type": "EXPRESSION",
        "name": AWS_ROLE_ATTRIBUTE + "SessionName",
        "values": ['"alice"'],
    }
    user = _aws_user({}, statements=[statement])

    claims = _claims_by_name(user)

    session_name = claims[AWS_ROLE_ATTRIBUTE + "SessionName"]
    assert (session_name.incomplete, session_name.incomplete_reason) == (
        True,
        "role_session_name_source_unproven",
    )
    rows = user._lookup.saml_claim_mappings("0oa_saml")
    assert [row["claim_name"] for row in rows].count(
        AWS_ROLE_ATTRIBUTE + "SessionName"
    ) == 1


def test_aws_join_all_roles_reads_group_assignment_profiles_from_the_lookup() -> None:
    user = _aws_user(
        {"joinAllRoles": True},
        profile={"samlRoles": ["Role1"]},
        groups=(("00g_a", "A"), ("00g_b", "B")),
        memberships=("00g_a", "00g_b"),
        assignment_profiles=(
            ("00g_a", {"samlRoles": [" RoleA ", 5]}),
            ("00g_b", {"samlRoles": ["RoleB"]}),
        ),
    )

    role = _claims_by_name(user)[AWS_ROLE_ATTRIBUTE]

    assert role.match_values == [
        _aws_pair("Role1"),
        _aws_pair("RoleA"),
        _aws_pair("RoleB"),
    ]
    assert role.incomplete_reason == "role_name_not_plain"  # the group role 5


_MAPPING = {
    "useGroupMapping": True,
    "appFilter": "okta",
    "groupFilter": DEFAULT_GROUP_FILTER,
    "roleValuePattern": DEFAULT_ROLE_VALUE_PATTERN,
}
_ADMIN_GROUP = ("00g_a", "aws#prod#Admin#123456789012")


@pytest.mark.parametrize(
    ("native", "setup", "values", "reason"),
    [
        pytest.param({"joinAllRoles": True}, {}, ["RoleA"], "role_pair_rule_unproven", id="member of a proven group"),
        pytest.param({"joinAllRoles": True}, {"memberships": (), "other_members": ("00g_a",)}, [], None, id="not a member of a proven group"),
        pytest.param({"joinAllRoles": True}, {"reported": {"00g_a": 2}}, [], "group_membership_incomplete", id="assigned group not proven"),
        pytest.param({"joinAllRoles": True}, {"reported": {"00g_a": 0}}, [], None, id="group reports no members"),
        pytest.param(_MAPPING, {"reported": {"00g_a": 2}}, [], "group_membership_incomplete", id="matching group not proven"),
        pytest.param({"joinAllRoles": True}, {"groups": (_ADMIN_GROUP, _ADMIN_GROUP)}, [], "group_membership_incomplete", id="duplicate group row"),
        pytest.param({"joinAllRoles": True}, {"reported": {"00g_a": None}}, [], "group_membership_incomplete", id="group without a member count"),
        pytest.param({"joinAllRoles": True}, {"other_members": ("00g_a",)}, [], "group_membership_incomplete", id="more members than reported"),
        pytest.param({"joinAllRoles": True}, {"memberships": ("00g_a", "00g_a")}, ["RoleA"], "role_pair_rule_unproven", id="repeated member row counts once"),
        pytest.param(_MAPPING, {"assignment_profiles": ()}, ["Admin"], "group_mapping_scope_unproven", id="proven matching group without an assignment"),
        pytest.param(_MAPPING, {"omit": ("groups.source",)}, ["Admin"], None, id="no groups.source column"),
        pytest.param(_MAPPING, {"assignment_profiles": (), "omit": ("group_assigned_apps",)}, ["Admin"], "group_mapping_scope_unproven", id="no group_assigned_apps table"),
        pytest.param(_MAPPING, {"memberships": (), "omit": ("group_memberships",)}, [], "group_membership_incomplete", id="no group_memberships table"),
    ],
)  # fmt: skip
def test_aws_role_sources_read_only_groups_with_proven_membership(
    native, setup, values, reason
) -> None:
    setup = {
        "groups": (_ADMIN_GROUP,),
        "memberships": ("00g_a",),
        "assignment_profiles": (("00g_a", {"samlRoles": ["RoleA"]}),),
    } | setup

    role = _claims_by_name(_aws_user(native, **setup))[AWS_ROLE_ATTRIBUTE]

    assert role.match_values == [_aws_pair(value) for value in values]
    assert role.incomplete_reason == reason
