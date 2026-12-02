"""Tests for the node_counts_only projected node count."""

import inspect
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import dlt
import pytest
from dlt.common.configuration.container import Container
from dlt.common.configuration.specs.pluggable_run_context import PluggableRunContext
from dlt.extract.source import DltSource
from openhound.core.app import Contract
from openhound.core.progress import Progress

from openhound_okta import main
from openhound_okta import source as source_module
from openhound_okta.auth import OktaTokenCredentials
from openhound_okta.kinds import nodes as nk
from openhound_okta.node_counts import COUNTED_NODE_KINDS, print_projected_nodes

# Source resources a node_counts_only collection leaves out: they feed edges
# or node properties, or are parents of such resources. A new resource has to
# be added either here or to COUNTED_NODE_KINDS.
SKIPPED_RESOURCES: frozenset[str] = frozenset(
    {
        "admin_group_member_factors",
        "application_grants",
        "application_group_push_mappings",
        "application_users",
        "built_in_role_permissions",
        "client_applications",
        "client_role_assignments",
        "custom_role_permissions",
        "group_assigned_apps",
        "group_memberships",
        "group_role_assignments",
        "identity_provider_users",
        "policy_mappings",
        "privileged_users",
        "resource_set_role_assignments",
        "resources",
        "user_factors",
        "user_role_assignments",
    }
)

FAKE_ROWS: dict[str, int] = {
    "organization": 1,
    "users": 3,
    "application_secrets": 2,
    "api_service_secrets": 1,
    "group_memberships": 4,
}


@contextmanager
def _dlt_project(directory: Path, config: str) -> Iterator[None]:
    """Run the block with `directory` as the DLT project holding `config`."""
    settings_directory = directory / ".dlt"
    settings_directory.mkdir()
    (settings_directory / "config.toml").write_text(config)
    run_context = Container()[PluggableRunContext]
    cookie = run_context.push_context()
    try:
        run_context.reload(str(directory))
        yield
    finally:
        run_context.pop_context(cookie)


def _fake_source(iterated: list[str]) -> DltSource:
    """Build an Okta-named source that records which resources were iterated."""

    def table(name: str, rows: int):
        @dlt.resource(name=name)
        def resource():
            iterated.append(name)
            yield from ({"id": f"{name}-{index}"} for index in range(rows))

        return resource()

    @dlt.source(name="okta")
    def fake():
        return tuple(table(name, rows) for name, rows in FAKE_ROWS.items())

    return fake()


def _collect(output_path: Path):
    """Invoke the registered collect command the way the CLI does."""
    return main.collect(
        output_path=output_path,
        resources=[],
        progress=Progress.log,
        tables_contract=Contract.evolve,
        columns_contract=Contract.evolve,
        data_type_contract=Contract.discard_row,
    )


@pytest.fixture
def iterated(monkeypatch, tmp_path) -> list[str]:
    """Swap in the fake source and keep DLT pipeline state out of ~/.dlt."""
    names: list[str] = []
    monkeypatch.setenv("DLT_DATA_DIR", str(tmp_path / "dlt-data"))
    monkeypatch.setattr(source_module, "source", lambda telemetry: _fake_source(names))
    return names


@pytest.mark.parametrize(
    ("config", "environment", "expected"),
    [
        ("", {}, False),
        ("[sources.source.okta]\nnode_counts_only = true", {}, True),
        ("[sources.source.okta]\nnode_counts_only = false", {}, False),
        ("", {"SOURCES__SOURCE__OKTA__NODE_COUNTS_ONLY": "true"}, True),
        (
            "[sources.source.okta]\nnode_counts_only = true",
            {"SOURCES__SOURCE__OKTA__NODE_COUNTS_ONLY": "false"},
            False,
        ),
    ],
)
def test_node_counts_only_enabled_reads_config_and_environment(
    monkeypatch, tmp_path, config, environment, expected
):
    for name, value in environment.items():
        monkeypatch.setenv(name, value)

    with _dlt_project(tmp_path, config):
        assert main.node_counts_only_enabled() is expected


def test_print_projected_nodes_sums_tables_sharing_a_kind(capsys):
    print_projected_nodes(
        {
            "users": 2,
            "saml_issuers": 1,
            "saml_trusted_issuers": 2,
            "group_memberships": 9,
            "_dlt_pipeline_state": 1,
        }
    )

    lines = capsys.readouterr().out.splitlines()
    assert [line.split() for line in lines[:-2]] == [
        [nk.SAML_ISSUER, "3"],
        [nk.USER, "2"],
    ]
    assert lines[-2] == "-" * len(lines[-1])
    assert lines[-1].split() == ["Estimated", "node", "count:", "5"]
    # Equal line lengths put the right-aligned counts and the total in one column.
    assert len({len(line) for line in lines}) == 1


def test_print_projected_nodes_without_rows_prints_only_the_total(capsys):
    print_projected_nodes({})

    separator, total = capsys.readouterr().out.splitlines()
    assert separator == "-" * len(total)
    assert total.split() == ["Estimated", "node", "count:", "0"]


def test_node_counts_only_collect_prints_counts_and_skips_edge_resources(
    monkeypatch, tmp_path, capsys, iterated
):
    monkeypatch.setenv("SOURCES__SOURCE__OKTA__NODE_COUNTS_ONLY", "true")
    output_path = tmp_path / "raw"

    _collect(output_path)

    # The table follows the collector's own progress output on stdout; kinds
    # without rows, such as groups here, are not listed.
    output = capsys.readouterr().out
    assert [line.split() for line in output.splitlines()[-5:-2]] == [
        [nk.CLIENT_SECRET, "3"],
        [nk.USER, "3"],
        [nk.ORG, "1"],
    ]
    assert nk.GROUP not in output
    assert "group_memberships" not in iterated
    assert (output_path / "okta" / "users").is_dir()
    assert not (output_path / "okta" / "group_memberships").exists()


def test_node_counts_only_collect_ends_with_the_total(
    monkeypatch, tmp_path, capsys, iterated
):
    monkeypatch.setenv("SOURCES__SOURCE__OKTA__NODE_COUNTS_ONLY", "true")

    _collect(tmp_path / "raw")

    total = capsys.readouterr().out.splitlines()[-1]
    assert total.split() == ["Estimated", "node", "count:", "7"]


def test_collect_without_node_counts_only_runs_every_resource(
    tmp_path, capsys, iterated
):
    _collect(tmp_path / "raw")

    assert set(iterated) == set(FAKE_ROWS)
    assert "Estimated node count" not in capsys.readouterr().out


def test_every_source_resource_is_counted_or_explicitly_skipped():
    credentials = OktaTokenCredentials(
        base_url="https://example.okta.test", token="token"
    )
    build = inspect.unwrap(source_module.source)
    names = {
        resource.name
        for limit_user_mfa_collection in (False, True)
        for resource in build(
            credentials=credentials,
            limit_user_mfa_collection=limit_user_mfa_collection,
        )
    }

    assert names - set(COUNTED_NODE_KINDS) == SKIPPED_RESOURCES
    assert set(COUNTED_NODE_KINDS) <= names
