"""Compare the full convert output for the synthetic Okta SAML collection."""

import gzip
import json
import os
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest
from openhound_saml_producer.testing.conformance import assert_conformant

from openhound_okta.models import Application, IdentityProvider
from openhound_okta.models import saml
from openhound_okta.models.saml_common import PRODUCER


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


@pytest.mark.parametrize("mode", ["expanded", "shadow"])
def test_saml_graph_matches_baseline(tmp_path: Path, mode: str) -> None:
    """Retain every record and property except `last_seen` and `traversable`."""
    tenants: dict[str, RowsByTable] = json.loads(
        (BASELINE_DIR / "input.json").read_text(encoding="utf-8")
    )
    graph: RowsByTable = {"nodes": [], "edges": []}
    for tenant, rows in tenants.items():
        output = _convert_tenant(tmp_path / tenant, tenant, rows, mode)
        for kind in graph:
            graph[kind].extend(output[kind])

    # The whole graph, so that the library also checks the reachability state of
    # each user that is a member of a granted group.
    assert assert_conformant({"graph": graph}, producer=PRODUCER) == []
    for node in graph["nodes"]:
        node["properties"].pop("last_seen", None)
    # OpenHound core 0.6 removes `traversable` from edges; core 0.5 keeps it.
    for edge in graph["edges"]:
        edge["properties"].pop("traversable", None)
    # IDs can be shared. Whole-record tie breaks also preserve repeated edges.
    graph["nodes"].sort(key=lambda node: (node["id"], _json(node)))
    graph["edges"].sort(key=_json)

    actual = json.dumps(graph, indent=2, sort_keys=True) + "\n"
    baseline = BASELINE_DIR / f"graph-{mode}.json"
    if os.environ.get("UPDATE_SAML_BASELINE") == "1":
        baseline.write_text(actual, encoding="utf-8")
    assert actual == baseline.read_text(encoding="utf-8")
