"""Compare the full convert output for the synthetic Okta SAML collection."""

import gzip
import json
import os
import subprocess
import sys
from collections import defaultdict
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from openhound_okta.models import Application, IdentityProvider
from openhound_okta.models import saml
from openhound_saml_producer.testing.conformance import assert_conformant


BASELINE_DIR = Path(__file__).parent / "test_data" / "saml_baseline"

type Record = dict[str, Any]
type RowsByTable = dict[str, list[Record]]


def _saml_rows(rows: RowsByTable, tenant: str) -> RowsByTable:
    """Build the derived collection tables from the synthetic native rows."""
    collected: RowsByTable = defaultdict(list)
    for row in rows["applications"]:
        application = Application.model_validate(row)
        for table, record in (
            (
                "saml_federation_providers",
                saml.saml_federation_provider_row(application),
            ),
            ("saml_issuers", saml.saml_issuer_row(application)),
        ):
            if record is not None:
                collected[table].append(record)
        collected["saml_assertion_consumer_services"].extend(
            saml.saml_acs_rows(application)
        )
        collected["saml_claim_mappings"].extend(
            saml.saml_claim_mapping_rows(application)
        )

    for row in rows.get("identity_providers", []):
        idp = IdentityProvider.model_validate(row)
        for table, record in (
            ("saml_service_providers", saml.saml_service_provider_row(idp, tenant)),
            ("saml_trusted_issuers", saml.saml_trusted_issuer_row(idp, tenant)),
            (
                "saml_account_resolution_rules",
                saml.saml_account_resolution_rule_row(idp),
            ),
            (
                "saml_account_resolution_fields",
                saml.saml_account_resolution_field_row(idp),
            ),
        ):
            if record is not None:
                collected[table].append(record)
        collected["saml_sp_assertion_consumer_services"].extend(
            saml.saml_sp_acs_rows(idp)
        )
    return collected


def _json(value: object) -> str:
    """Serialize JSON with stable object key order and exact scalar types."""
    return json.dumps(value, sort_keys=True)


def _convert_tenant(
    directory: Path, tenant: str, rows: RowsByTable, mode: str
) -> RowsByTable:
    """Run the real offline preprocessing and conversion for one tenant."""
    raw = directory / "raw"
    for table, records in (rows | _saml_rows(rows, tenant)).items():
        if not records:
            continue
        table_dir = raw / table
        table_dir.mkdir(parents=True)
        with gzip.open(table_dir / "rows.jsonl.gz", "wt", encoding="utf-8") as file:
            file.writelines(_json(record) + "\n" for record in records)

    lookup = directory / "lookup.duckdb"
    output = directory / "graph"
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT") if key in os.environ}
    env.update(
        {
            "DLT_CONFIG_FOLDER": str(directory / "dlt-config"),
            "DLT_DATA_DIR": str(directory / "dlt"),
            "RUNTIME__LOG_PATH": str(directory / "logs"),
            "RUNTIME__DLTHUB_TELEMETRY": "false",
            "SOURCES__SOURCE__OKTA__CREDENTIALS__BASE_URL": f"https://{tenant}",
            "SOURCES__SOURCE__OKTA__CREDENTIALS__TOKEN": "fixture-placeholder",
            "SOURCES__SOURCE__OKTA__SAML_GROUP_ELIGIBILITY_MODE": mode,
        }
    )
    for phase, args in (
        ("preprocess", [raw, lookup]),
        ("convert", [raw, output, "--lookup-file", lookup]),
    ):
        result = subprocess.run(
            [sys.executable, "-m", "openhound.main", phase, "okta", *map(str, args)],
            cwd=directory,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, (
            f"{phase} {tenant}:\n{result.stdout}\n{result.stderr}"
        )

    graph: RowsByTable = {"nodes": [], "edges": []}
    for path in output.glob("*.json"):
        page = json.loads(path.read_text(encoding="utf-8"))["graph"]
        for kind in graph:
            graph[kind].extend(page.get(kind, []))
    assert graph["nodes"] and graph["edges"], f"No graph output for {tenant}"
    return graph


def _assert_inbound_conformant(graph: RowsByTable) -> None:
    """Check the producer-built inbound subgraph in the real convert output."""
    providers = {
        node["id"] for node in graph["nodes"] if "SAML_ServiceProvider" in node["kinds"]
    }
    provider_edges = [
        edge
        for edge in graph["edges"]
        if edge["kind"].startswith("SAML_")
        and (
            edge["start"].get("value") in providers
            or edge["end"].get("value") in providers
        )
    ]
    rule_ids = {
        edge["end"]["value"]
        for edge in provider_edges
        if edge["kind"] == "SAML_HasAccountResolutionRule"
    }
    rule_edges = [
        edge
        for edge in graph["edges"]
        if edge["kind"] == "SAML_UsesAccountResolutionField"
        and edge["start"].get("value") in rule_ids
    ]
    field_ids = {edge["end"]["value"] for edge in rule_edges}
    value_edges = [
        edge
        for edge in graph["edges"]
        if edge["kind"] == "SAML_HasAccountResolutionValue"
        and edge["end"].get("value") in field_ids
    ]
    edges = provider_edges + rule_edges + value_edges
    node_ids = (
        providers
        | rule_ids
        | field_ids
        | {
            edge["end"]["value"]
            for edge in provider_edges
            if edge["kind"] in {"SAML_TrustsIssuer", "SAML_HasAssertionConsumerService"}
        }
    )
    nodes = [node for node in graph["nodes"] if node["id"] in node_ids]
    assert nodes and edges
    assert (
        assert_conformant(
            {"graph": {"nodes": nodes, "edges": edges}}, producer=saml.INBOUND_PRODUCER
        )
        == []
    )
    keys = [
        (edge["start"]["value"], edge["kind"], edge["end"]["value"]) for edge in edges
    ]
    assert len(keys) == len(set(keys))


@pytest.mark.parametrize("mode", ["expanded", "shadow"])
def test_saml_graph_matches_baseline(tmp_path: Path, mode: str) -> None:
    """Retain every record and property except the converter's run timestamp."""
    tenants: dict[str, RowsByTable] = json.loads(
        (BASELINE_DIR / "input.json").read_text(encoding="utf-8")
    )
    graph: RowsByTable = {"nodes": [], "edges": []}
    for tenant, rows in tenants.items():
        output = _convert_tenant(tmp_path / tenant, tenant, rows, mode)
        log = (tmp_path / tenant / "logs" / "openhound.log").read_text(encoding="utf-8")
        summaries = [
            line for line in log.splitlines() if "Inbound SAML warning summary:" in line
        ]
        assert len(summaries) == 1
        assert summaries[0].endswith("Inbound SAML warning summary: {}")
        for kind in graph:
            graph[kind].extend(output[kind])

    for node in graph["nodes"]:
        node["properties"].pop("last_seen", None)
    _assert_inbound_conformant(graph)
    # IDs can be shared. Whole-record tie breaks also preserve repeated edges.
    graph["nodes"].sort(key=lambda node: (node["id"], _json(node)))
    graph["edges"].sort(key=_json)

    actual = json.dumps(graph, indent=2, sort_keys=True) + "\n"
    baseline = BASELINE_DIR / f"graph-{mode}.json"
    if os.environ.get("UPDATE_SAML_BASELINE") == "1":
        baseline.write_text(actual, encoding="utf-8")
    assert actual == baseline.read_text(encoding="utf-8")


def test_blank_inbound_issuer_is_withheld_in_whole_convert(tmp_path: Path) -> None:
    """A blank saved issuer cannot abort conversion or create a trust edge."""
    tenants = json.loads((BASELINE_DIR / "input.json").read_text(encoding="utf-8"))
    tenant = "preview2.baseline.example.test"
    rows = tenants[tenant]
    unsupported_provider = deepcopy(rows["identity_providers"][0])
    unsupported_provider["id"] = "0oa-unsupported"
    unsupported_provider["policy"]["subject"]["userNameTemplate"]["template"] = (
        "fixture-assertion-value-must-not-be-logged"
    )
    rows["identity_providers"].append(unsupported_provider)
    rows["identity_providers"][0]["protocol"]["credentials"]["trust"]["issuer"] = "   "

    graph = _convert_tenant(tmp_path / tenant, tenant, rows, "expanded")
    _assert_inbound_conformant(graph)

    assert any("SAML_ServiceProvider" in node["kinds"] for node in graph["nodes"])
    providers = {
        node["properties"]["native_object_id"]: node["id"]
        for node in graph["nodes"]
        if "SAML_ServiceProvider" in node["kinds"]
    }
    trusts = [edge for edge in graph["edges"] if edge["kind"] == "SAML_TrustsIssuer"]
    assert [edge["start"]["value"] for edge in trusts] == [providers["0oa-unsupported"]]
    assert any(edge["kind"] == "SAML_HasAccount" for edge in graph["edges"])
    log = (tmp_path / tenant / "logs" / "openhound.log").read_text(encoding="utf-8")
    assert (
        "issuer_omitted_blank_value for 0oa-inbound: issuer trust edge was omitted"
        in log
    )
    assert (
        "policy_subject_user_name_template_is_unsupported for 0oa-unsupported: "
        "account resolution rule was omitted"
    ) in log
    summaries = [
        line for line in log.splitlines() if "Inbound SAML warning summary:" in line
    ]
    assert len(summaries) == 1
    assert summaries[0].endswith(
        "Inbound SAML warning summary: {'issuer_omitted_blank_value': 1, "
        "'policy_subject_user_name_template_is_unsupported': 1}"
    )
    assert "fixture-assertion-value-must-not-be-logged" not in log


def test_saved_external_id_alias_is_resolved_before_dlt_normalization(
    tmp_path: Path,
) -> None:
    """An explicit camel-case value must survive the real preprocessing entry point."""
    tenants = json.loads((BASELINE_DIR / "input.json").read_text(encoding="utf-8"))
    tenant = "preview2.baseline.example.test"
    rows = tenants[tenant]
    links = rows["identity_provider_users"]
    original = links[0]
    links.append({**original, "externalId": "uncertain-external-id"})

    graph = _convert_tenant(tmp_path / tenant, tenant, rows, "expanded")
    _assert_inbound_conformant(graph)
    accounts = [
        edge["properties"]
        for edge in graph["edges"]
        if edge["kind"] == "SAML_HasAccount"
        and edge["end"]["value"] == original["id"].upper()
    ]
    assert len(accounts) == 1
    account = accounts[0]
    assert account["direct_binding"] is False
    assert account["incomplete_match_value_fields"] == ["scoped_exact_match_values"]
    assert account["okta_incomplete_reason"] == "conflicting_account_records"
    assert account["match_values"] == account["email_match_values"]
    assert original["external_id"] not in account["match_values"]
    log = (tmp_path / tenant / "logs" / "openhound.log").read_text(encoding="utf-8")
    assert "conflicting_account_records for 00u-target: externalId" in log
    assert "uncertain-external-id" not in log
