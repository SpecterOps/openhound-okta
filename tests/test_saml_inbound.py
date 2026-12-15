"""Inbound SAML facts: the graph that the library builds from collected rows."""

import json
import logging
from dataclasses import asdict
from pathlib import Path
from typing import Any

import duckdb
import pytest
from openhound_saml_producer.testing.conformance import assert_conformant

from openhound_okta.lookup import OktaLookup
from openhound_okta.models.saml import (
    saml_account_resolution_field_row,
    saml_account_resolution_rule_row,
    saml_service_provider_row,
    saml_sp_acs_rows,
    saml_trusted_issuer_row,
)
from openhound_okta.models.saml_inbound import (
    PRODUCER,
    SamlAccountResolutionField,
    SamlAccountResolutionRule,
    SamlServiceProvider,
    SamlServiceProviderAssertionConsumerService,
    SamlTrustedIssuer,
)
from openhound_okta.sql_queries import read_sql
from openhound_okta.transforms import SAML_FILES
from tests.test_saml import (
    TEST_TENANT_DOMAIN,
    _automatic_username_policy,
    _identity_provider,
)

type Rows = dict[str, list[dict[str, Any]]]


def _user(user_id: str, login: str | None, status: str = "ACTIVE") -> dict[str, Any]:
    profile = json.dumps({"login": login}) if login else None
    return {"id": user_id, "status": status, "profile": profile}


def _link(user_id: str, external_id: str) -> dict[str, Any]:
    return {
        "id": user_id,
        "idp_id": "0oa_idp",
        "idp_type": "SAML2",
        "idp_protocol_type": "SAML2",
        "idp_status": "ACTIVE",
        "idp_subject_user_name_template": "idpuser.email",
        "external_id": external_id,
        "profile": json.dumps({"email": f"{user_id}@example.test"}),
    }


def _without_none(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _without_none(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_without_none(v) for v in value]
    return value


def _convert(
    tmp_path: Path,
    rows: Rows,
    idp: Any = None,
    *,
    others: tuple[Any, ...] = (),
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run the inbound SQL and the inbound assets over collected rows.

    `rows` replaces a table. `others` are more IdPs.
    """
    idps = [idp or _identity_provider(policy=_automatic_username_policy()), *others]
    tables: Rows = {
        "organization": [{"id": "00o_example"}],
        "saml_service_providers": [
            saml_service_provider_row(i, TEST_TENANT_DOMAIN) for i in idps
        ],
        "saml_trusted_issuers": [
            saml_trusted_issuer_row(i, TEST_TENANT_DOMAIN) for i in idps
        ],
        "saml_account_resolution_rules": [
            saml_account_resolution_rule_row(i) for i in idps
        ],
        "saml_account_resolution_fields": [
            saml_account_resolution_field_row(i) for i in idps
        ],
        "saml_sp_assertion_consumer_services": [
            row for i in idps for row in saml_sp_acs_rows(i)
        ],
    } | rows
    con = duckdb.connect()
    con.execute("CREATE SCHEMA okta")
    tmp_path.mkdir(exist_ok=True)
    for name, records in tables.items():
        records = [record for record in records if record]
        if records:
            path = tmp_path / f"{name}.jsonl"
            path.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
            con.execute(
                f"CREATE TABLE okta.{name} AS SELECT * FROM read_json('{path}')"
            )
    con.execute(
        "CREATE TABLE IF NOT EXISTS okta.users (id VARCHAR, status VARCHAR, profile JSON)"
    )
    con.execute("CREATE TABLE okta.groups (id VARCHAR)")
    con.execute("CREATE TABLE okta.group_assigned_apps (id VARCHAR, group_id VARCHAR)")
    for filename in SAML_FILES:
        con.execute(read_sql(filename, "okta"))
    lookup = OktaLookup(con)

    assets = [
        asset.model_validate(row)
        for asset, table in (
            (SamlServiceProvider, "saml_service_providers"),
            (SamlTrustedIssuer, "saml_trusted_issuers"),
            (
                SamlServiceProviderAssertionConsumerService,
                "saml_sp_assertion_consumer_services",
            ),
            (SamlAccountResolutionRule, "saml_account_resolution_rules"),
            (SamlAccountResolutionField, "saml_account_resolution_fields"),
        )
        for row in tables[table]
        if row
    ]
    nodes, edges = [], []
    for asset in assets:
        asset._lookup = lookup
        if node := asset.as_node:
            nodes.append(asdict(node))
        edges.extend(asdict(edge) for edge in asset.edges)
    # The converter leaves out a property that is None.
    nodes, edges = _without_none(nodes), _without_none(edges)
    payload = {"graph": {"nodes": nodes, "edges": edges}}
    assert assert_conformant(payload, producer=PRODUCER) == []
    keys = [(e["start"]["value"], e["kind"], e["end"]["value"]) for e in edges]
    assert len(keys) == len(set(keys)), "one edge for each start, kind, and end"
    return nodes, edges


def _provider(nodes: list[dict[str, Any]]) -> dict[str, Any]:
    return next(n for n in nodes if "SAML_ServiceProvider" in n["kinds"])["properties"]


def _accounts(edges: list[dict[str, Any]], kind: str) -> dict[str, dict[str, Any]]:
    """Map each account to its edge properties. The account is the start of a value edge."""
    end = "start" if kind == "SAML_HasAccountResolutionValue" else "end"
    return {e[end]["value"]: e["properties"] for e in edges if e["kind"] == kind}


def test_inbound_graph_keeps_the_direct_link_and_the_login_rule(tmp_path: Path) -> None:
    nodes, edges = _convert(
        tmp_path,
        {
            "users": [
                _user("00u_a", "a@example.test"),
                _user("00u_b", "b@example.test"),
            ],
            "identity_provider_users": [_link("00u_a", "ext-a")],
        },
    )

    accounts = _accounts(edges, "SAML_HasAccount")
    assert accounts["00U_A"]["direct_binding"] is True
    assert accounts["00U_B"]["direct_binding"] is False
    assert accounts["00U_B"]["match_values"] == ["b@example.test"]
    assert {"SAML_TrustsIssuer", "SAML_HasAssertionConsumerService"} <= {
        e["kind"] for e in edges
    }
    # The library writes an empty list when no fact is omitted.
    assert _provider(nodes)["omitted_facts"] == []


def test_unsupported_policy_omits_the_rule_and_the_rule_accounts(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    policy = _automatic_username_policy()
    policy["accountLink"]["action"] = "DISABLED"
    with caplog.at_level(logging.WARNING):
        nodes, edges = _convert(
            tmp_path,
            {"users": [_user("00u_b", "b@example.test")]},
            _identity_provider(policy=policy),
        )

    assert _provider(nodes)["omitted_facts"] == ["okta_rule_omitted_unsupported_policy"]
    assert "policy.accountLink.action_must_be_AUTO" in caplog.text
    assert not {"SAML_HasAccount", "SAML_HasAccountResolutionRule"} & {
        e["kind"] for e in edges
    }
    assert "SAML_TrustsIssuer" in {e["kind"] for e in edges}


def test_conflicting_login_rows_give_an_unresolved_rule_value(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        _, edges = _convert(
            tmp_path,
            {
                "users": [
                    _user("00u_a", "a@example.test"),
                    _user("00u_a", "other@example.test"),
                    _user("00u_b", "b@example.test"),
                ]
            },
        )

    value = _accounts(edges, "SAML_HasAccountResolutionValue")
    assert value["00U_A"]["incomplete"] is True
    assert value["00U_A"]["incomplete_reason"] == "conflicting_account_records"
    assert value["00U_A"]["match_values"] == []
    account = _accounts(edges, "SAML_HasAccount")["00U_A"]
    assert account["incomplete_reason"] == "conflicting_account_records"
    assert account["match_values"] == []
    assert value["00U_B"]["match_values"] == ["b@example.test"]
    assert "id=00u_a" in caplog.text
    assert "other@example.test" not in caplog.text


def test_conflicting_link_rows_give_no_direct_binding(tmp_path: Path) -> None:
    _, edges = _convert(
        tmp_path,
        {
            "users": [_user("00u_a", "a@example.test")],
            "identity_provider_users": [
                _link("00u_a", "ext-1"),
                _link("00u_a", "ext-2"),
            ],
        },
    )

    account = _accounts(edges, "SAML_HasAccount")["00U_A"]
    assert account["direct_binding"] is False
    assert account["incomplete_reason"] == "conflicting_account_records"
    assert account["incomplete_match_value_fields"]
    assert account["match_values"] == []


def test_link_rows_that_differ_only_in_the_idp_url_give_no_direct_binding(
    tmp_path: Path,
) -> None:
    link = _link("00u_a", "ext-1")
    _, edges = _convert(
        tmp_path,
        {
            "users": [_user("00u_a", "a@example.test")],
            "identity_provider_users": [
                link,
                link | {"idp_url": "https://other.example.test/saml"},
            ],
        },
    )

    account = _accounts(edges, "SAML_HasAccount")["00U_A"]
    assert account["direct_binding"] is False
    assert account["incomplete_reason"] == "conflicting_account_records"


def test_link_rows_that_disagree_on_idp_status_keep_the_conflict_mark(
    tmp_path: Path,
) -> None:
    _, edges = _convert(
        tmp_path,
        {
            "users": [_user("00u_a", "a@example.test")],
            "identity_provider_users": [
                _link("00u_a", "ext-1"),
                _link("00u_a", "ext-2") | {"idp_status": "INACTIVE"},
            ],
        },
    )

    account = _accounts(edges, "SAML_HasAccount")["00U_A"]
    assert account["direct_binding"] is False
    assert account["incomplete_reason"] == "conflicting_account_records"


def test_rule_rows_that_disagree_omit_the_rule(tmp_path: Path) -> None:
    idp = _identity_provider(policy=_automatic_username_policy())
    rule = saml_account_resolution_rule_row(idp)
    nodes, edges = _convert(
        tmp_path,
        {
            "users": [_user("00u_b", "b@example.test")],
            "saml_account_resolution_rules": [
                rule,
                rule | {"expression": rule["expression"] + " "},
            ],
        },
        idp,
    )

    assert "okta_rule_omitted_conflicting_rows" in _provider(nodes)["omitted_facts"]
    kinds = {kind for n in nodes for kind in n["kinds"]}
    assert "SAML_AccountResolutionRule" not in kinds
    assert "SAML_AccountResolutionField" not in kinds
    assert "SAML_HasAccount" not in {e["kind"] for e in edges}


@pytest.mark.parametrize(
    ("table", "code", "gone_kind"),
    [
        ("saml_trusted_issuers", "issuer_omitted_missing_row", "SAML_TrustsIssuer"),
        (
            "saml_sp_assertion_consumer_services",
            "okta_route_omitted_missing_row",
            "SAML_HasAssertionConsumerService",
        ),
    ],
)
def test_missing_rows_mark_the_provider_and_keep_the_rest(
    tmp_path: Path, table: str, code: str, gone_kind: str
) -> None:
    nodes, edges = _convert(
        tmp_path,
        {"users": [_user("00u_b", "b@example.test")], table: [{}]},
    )

    assert code in _provider(nodes)["omitted_facts"]
    assert gone_kind not in {e["kind"] for e in edges}
    assert "SAML_HasAccount" in {e["kind"] for e in edges}


def test_blank_issuer_stops_nothing_and_gives_no_trust_edge(tmp_path: Path) -> None:
    idp = _identity_provider(policy=_automatic_username_policy())
    issuer_row = saml_trusted_issuer_row(idp, TEST_TENANT_DOMAIN)
    issuer_row["entity_id"] = "   "
    nodes, edges = _convert(
        tmp_path,
        {
            "saml_trusted_issuers": [issuer_row],
            "users": [_user("00u_b", "b@example.test")],
        },
        idp,
    )

    assert _provider(nodes)["omitted_facts"] == ["okta_issuer_omitted_invalid_value"]
    assert "SAML_TrustsIssuer" not in {e["kind"] for e in edges}
    assert not [n for n in nodes if "SAML_Issuer" in n["kinds"]]


def test_rows_of_one_endpoint_give_one_route_with_the_properties_that_agree(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    url = "https://example.okta.test/sso/saml2/0oa_idp"
    idp = _identity_provider(
        policy=_automatic_username_policy(),
        saml_metadata_entity_id="https://www.okta.com/saml2/service-provider",
        saml_metadata_acs_endpoints=[
            {"url": url, "binding": "HTTP-POST", "is_default": True},
            {"url": url, "binding": "HTTP-Redirect", "index": 1},
        ],
    )

    with caplog.at_level(logging.WARNING):
        nodes, edges = _convert(tmp_path, {}, idp)

    # The rows state different bindings, so the route has none. Only one row
    # states the index and only one the default flag, so the route keeps them.
    (route,) = [e for e in edges if e["kind"] == "SAML_HasAssertionConsumerService"]
    assert "binding" not in route["properties"]
    assert (route["properties"]["index"], route["properties"]["is_default"]) == (
        1,
        True,
    )
    assert _provider(nodes)["omitted_facts"] == []
    assert caplog.text.count("reason=route_properties_differ") == 1


def test_provider_rows_that_disagree_give_one_marked_identity(tmp_path: Path) -> None:
    first = _identity_provider(policy=_automatic_username_policy())
    other = _identity_provider(
        id="0oa_other",
        name="Other IdP",
        policy=_automatic_username_policy(),
        _links={"acs": {"href": "https://example.okta.test/sso/saml2/0oa_other"}},
    )
    row = saml_service_provider_row(first, TEST_TENANT_DOMAIN)
    other_row = saml_service_provider_row(other, TEST_TENANT_DOMAIN)
    nodes, edges = _convert(
        tmp_path,
        {
            "saml_service_providers": [row, {**row, "idp_name": "Renamed"}, other_row],
            "users": [_user("00u_b", "b@example.test")],
        },
        first,
        others=(other,),
    )

    marked = [n for n in nodes if n["properties"].get("native_object_id") == "0oa_idp"]
    assert len(marked) == 2
    assert marked[0] == marked[1]
    assert marked[0]["properties"]["omitted_facts"] == [
        "okta_provider_evidence_repeated_rows"
    ]
    assert marked[0]["properties"]["name"] == "0oa_idp"
    assert not [
        e for e in edges if marked[0]["id"] in (e["start"]["value"], e["end"]["value"])
    ]
    assert len([n for n in nodes if "SAML_AccountResolutionRule" in n["kinds"]]) == 1
    complete = next(
        n for n in nodes if n["properties"].get("native_object_id") == "0oa_other"
    )
    assert complete["properties"]["omitted_facts"] == []
    assert any(e["start"]["value"] == complete["id"] for e in edges)
