import json
from pathlib import Path
from unittest.mock import Mock

import duckdb
import pytest

import openhound_okta.transforms as transforms_module
from openhound_okta.sql_queries import SQL_TRANSFORMS_PATH, read_sql
from openhound_okta.transforms import USERS_ID_INDEX_NAME, ensure_users_id_index


class _CountingConnection:
    def __init__(self, connection: duckdb.DuckDBPyConnection):
        self.connection = connection
        self.index_ddl_statements = 0

    def execute(self, query, parameters=None):
        normalized = " ".join(query.split()).lower()
        if normalized.startswith(f"create index {USERS_ID_INDEX_NAME}"):
            self.index_ddl_statements += 1
        if parameters is None:
            self.connection.execute(query)
        else:
            self.connection.execute(query, parameters)
        return self

    def fetchall(self):
        return self.connection.fetchall()


def _create_users_table(
    connection: duckdb.DuckDBPyConnection, schema: str = "okta"
) -> None:
    connection.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
    connection.execute(
        f'CREATE TABLE "{schema}".users (id VARCHAR, status VARCHAR, profile JSON)'
    )


def _index_rows(connection: duckdb.DuckDBPyConnection, schema: str) -> list[tuple]:
    return connection.execute(
        """
        SELECT schema_name, table_name, index_name, is_unique, expressions
        FROM duckdb_indexes()
        WHERE schema_name = ? AND index_name = ?
        """,
        [schema, USERS_ID_INDEX_NAME],
    ).fetchall()


def test_users_id_index_is_non_unique_repeat_safe_and_recreated() -> None:
    raw_connection = duckdb.connect(":memory:")
    connection = _CountingConnection(raw_connection)
    _create_users_table(connection)
    connection.execute(
        """
        INSERT INTO okta.users VALUES
            ('duplicate', 'ACTIVE', '{}'),
            ('duplicate', 'SUSPENDED', '{}')
        """
    )

    assert ensure_users_id_index(connection) is True
    assert _index_rows(connection, "okta") == [
        ("okta", "users", USERS_ID_INDEX_NAME, False, "[id]")
    ]
    assert ensure_users_id_index(connection) is False
    assert len(_index_rows(connection, "okta")) == 1
    assert connection.index_ddl_statements == 1

    connection.execute(
        """
        CREATE OR REPLACE TABLE okta.users (
            id VARCHAR,
            status VARCHAR,
            profile JSON
        )
        """
    )
    assert _index_rows(connection, "okta") == []
    assert ensure_users_id_index(connection) is True
    assert len(_index_rows(connection, "okta")) == 1
    assert connection.index_ddl_statements == 2
    raw_connection.close()


@pytest.mark.parametrize(
    "index_sql",
    (
        f"CREATE INDEX {USERS_ID_INDEX_NAME} ON okta.unrelated(id)",
        f"CREATE UNIQUE INDEX {USERS_ID_INDEX_NAME} ON okta.users(id)",
        f"CREATE INDEX {USERS_ID_INDEX_NAME} ON okta.users(lower(id))",
    ),
)
def test_users_id_index_rejects_incompatible_index_in_target_schema(
    index_sql: str,
) -> None:
    connection = duckdb.connect(":memory:")
    _create_users_table(connection)
    connection.execute("CREATE TABLE okta.unrelated (id VARCHAR)")
    connection.execute(index_sql)

    with pytest.raises(RuntimeError, match="incompatible DuckDB index"):
        ensure_users_id_index(connection)

    assert len(_index_rows(connection, "okta")) == 1
    connection.close()


def test_users_id_index_ignores_same_name_in_another_schema() -> None:
    connection = duckdb.connect(":memory:")
    _create_users_table(connection, "okta")
    _create_users_table(connection, "another_extension")
    connection.execute(
        f"CREATE INDEX {USERS_ID_INDEX_NAME} ON another_extension.users(id)"
    )

    assert ensure_users_id_index(connection, "okta") is True
    assert _index_rows(connection, "okta") == [
        ("okta", "users", USERS_ID_INDEX_NAME, False, "[id]")
    ]
    assert _index_rows(connection, "another_extension") == [
        ("another_extension", "users", USERS_ID_INDEX_NAME, False, "[id]")
    ]
    connection.close()


def test_transforms_runs_preprocessing_in_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Run the users index, staging SQL, group mapping, and Role SQL in order."""
    calls = []
    connection = Mock()
    connection.execute.side_effect = lambda query: calls.append(query)
    monkeypatch.setattr(
        transforms_module,
        "ensure_users_id_index",
        lambda con, schema: calls.append((con, schema)),
    )

    monkeypatch.setattr(
        transforms_module,
        "aws_group_mapping",
        lambda con, schema: calls.append(("aws_group_mapping", con, schema)),
    )
    transforms_module.transforms(connection, "tenant_schema")

    filenames = [
        "05_ensure_admin_source_tables.sql",
        "10_principals_with_admin_roles.sql",
        "11_insert_admin_groups.sql",
        "20_insert_privileged_users.sql",
        "21_insert_user_role_assignments.sql",
        "22_insert_group_role_assignments.sql",
        "23_insert_client_role_assignments.sql",
        "24_insert_admin_group_members.sql",
        "25_insert_role_assigned_group_members.sql",
        "26_insert_resource_set_users.sql",
        "27_insert_resource_set_group_members.sql",
        "28_insert_resource_set_groups.sql",
        "29_insert_resource_set_applications.sql",
        "30_deduplicate_admin_principals.sql",
        "40_non_admin_users.sql",
        "50_non_admin_groups.sql",
        "60_non_admin_apps.sql",
        "70_ensure_aws_source_tables.sql",
        "73_aws_group_mapping_plans.sql",
        "74_aws_group_mapping.sql",
    ]

    def render_sql(name: str) -> str:
        """Read the expected SQL for the requested tenant schema."""
        return (
            (SQL_TRANSFORMS_PATH / name)
            .read_text(encoding="utf-8")
            .replace("__SCHEMA__", "tenant_schema")
        )

    assert calls == [
        (connection, "tenant_schema"),
        *(render_sql(name) for name in filenames),
        ("aws_group_mapping", connection, "tenant_schema"),
        render_sql("80_aws_role_sources.sql"),
        render_sql("81_aws_role_sources_index.sql"),
        *(render_sql(name) for name in transforms_module.SAML_INBOUND_FILES),
    ]


@pytest.mark.parametrize(
    "filename",
    transforms_module.SQL_TRANSFORMS_FILES
    + transforms_module.AWS_ROLE_SOURCES_FILES
    + transforms_module.SAML_INBOUND_FILES,
)
@pytest.mark.parametrize(
    "error_type", (duckdb.CatalogException, duckdb.BinderException)
)
def test_transforms_propagates_sql_errors(
    monkeypatch: pytest.MonkeyPatch, filename: str, error_type: type[Exception]
) -> None:
    """Every SQL transform propagates catalog and binder errors."""
    error = error_type("SQL error")
    query_with_error = read_sql(filename, transforms_module.DEFAULT_SCHEMA)

    def execute(query: str) -> None:
        """Raise the error when preprocessing reaches the selected file."""
        if query == query_with_error:
            raise error

    connection = Mock()
    connection.execute.side_effect = execute
    monkeypatch.setattr(transforms_module, "ensure_users_id_index", Mock())
    monkeypatch.setattr(transforms_module, "aws_group_mapping", Mock())

    with pytest.raises(error_type) as raised:
        transforms_module.transforms(connection)
    assert raised.value is error
    connection.execute.assert_called_with(query_with_error)


@pytest.mark.parametrize("schema", ("okta", "tenant_schema"))
def test_transforms_continues_without_admin_role_source_tables(schema: str) -> None:
    """Missing admin-role sources do not prevent non-admin tables being built."""
    with duckdb.connect(":memory:") as connection:
        connection.execute(f"CREATE SCHEMA {schema}")
        for table in ("users", "groups", "applications"):
            connection.execute(f"CREATE TABLE {schema}.{table} (id VARCHAR)")
            connection.execute(f"INSERT INTO {schema}.{table} VALUES ('normal')")
        connection.execute(f"ALTER TABLE {schema}.groups ADD COLUMN _embedded JSON")

        transforms_module.transforms(connection, schema)

        role_columns = [
            ("id", "VARCHAR"),
            ("source_id", "VARCHAR"),
            ("status", "VARCHAR"),
            ("assignment_type", "VARCHAR"),
        ]
        placeholders = {
            "privileged_users": [("id", "VARCHAR")],
            "user_role_assignments": role_columns,
            "group_role_assignments": role_columns,
            "client_role_assignments": role_columns,
            "group_memberships": [
                ("id", "VARCHAR"),
                ("group_id", "VARCHAR"),
                ("group_has_admin_privilege", "BOOLEAN"),
            ],
            "resource_set_role_assignments": [
                ("id", "VARCHAR"),
                ("resource_set_id", "VARCHAR"),
                ("assignee_id", "VARCHAR"),
            ],
        }
        for table, columns in placeholders.items():
            description = connection.execute(f"DESCRIBE {schema}.{table}").fetchall()
            assert [(row[0], row[1]) for row in description] == columns
            assert (
                connection.execute(f"SELECT * FROM {schema}.{table}").fetchall() == []
            )

        assert (
            connection.execute(
                f"SELECT * FROM {schema}.principals_with_admin_roles"
            ).fetchall()
            == []
        )
        for table in ("non_admin_users", "non_admin_groups", "non_admin_apps"):
            assert connection.execute(
                f"SELECT id FROM {schema}.{table}"
            ).fetchall() == [("normal",)]


def test_sql_transforms_succeed_with_fixtures() -> None:
    """Preprocessing preserves existing source schemas and data on repeated runs."""
    with duckdb.connect(":memory:") as connection:
        connection.execute("CREATE SCHEMA okta")
        fixture_directory = Path(__file__).parent / "test_data" / "transforms"
        fixtures = {
            "users": "users.json",
            "groups": "groups.json",
            "applications": "applications.json",
            "privileged_users": "privileged_users.json",
            "user_role_assignments": "user_role_assignments.json",
            "group_role_assignments": "group_role_assignments.json",
            "client_role_assignments": "client_role_assignments.json",
            "group_memberships": "group_memberships.json",
            "resource_set_role_assignments": "resource_set_role_assignments.json",
        }
        for table, filename in fixtures.items():
            connection.execute(
                f"CREATE TABLE okta.{table} AS SELECT * FROM read_json(?)",
                [str(fixture_directory / filename)],
            )

        snapshots = {
            table: (
                connection.execute(f"DESCRIBE okta.{table}").fetchall(),
                connection.execute(
                    f"SELECT * FROM okta.{table} ORDER BY ALL"
                ).fetchall(),
            )
            for table in fixtures
        }

        for _ in range(2):
            transforms_module.transforms(connection)
            for table, (columns, rows) in snapshots.items():
                assert (
                    connection.execute(f"DESCRIBE okta.{table}").fetchall() == columns
                )
                assert (
                    connection.execute(
                        f"SELECT * FROM okta.{table} ORDER BY ALL"
                    ).fetchall()
                    == rows
                )


def test_aws_role_sources_mark_missing_assigned_group_as_unproven() -> None:
    """Mark each user on the affected app when its assigned group is missing."""
    with duckdb.connect(":memory:") as connection:
        _create_users_table(connection)
        connection.execute("""
            CREATE TABLE okta.groups (id VARCHAR, _embedded JSON);
            INSERT INTO okta.groups VALUES ('known', '{"stats":{"usersCount":0}}');
            CREATE TABLE okta.applications (id VARCHAR, name VARCHAR);
            INSERT INTO okta.applications VALUES
                ('affected', 'amazon_aws'), ('control', 'amazon_aws');
            CREATE TABLE okta.application_users (id VARCHAR, app_id VARCHAR);
            INSERT INTO okta.application_users VALUES
                ('user-1', 'affected'), ('user-2', 'affected'), ('user-1', 'control');
            CREATE TABLE okta.group_assigned_apps (id VARCHAR, group_id VARCHAR);
            INSERT INTO okta.group_assigned_apps VALUES
                ('affected', 'missing'), ('control', 'known');
        """)

        transforms_module.transforms(connection)

        assert connection.execute("""
            SELECT app_id, user_id, assigned, assigned_unproven, mapped_unproven
            FROM okta.aws_role_sources
            ORDER BY app_id, user_id
        """).fetchall() == [
            ("affected", "user-1", None, True, False),
            ("affected", "user-2", None, True, False),
            ("control", "user-1", None, False, False),
        ]


def test_group_mapping_isolates_a_pattern_rejected_by_duckdb() -> None:
    """A rejected application filter leaves the other app's mapping intact."""
    common = {
        "useGroupMapping": True,
        "appFilter": "okta",
        "roleValuePattern": (
            "arn:aws:iam::${accountid}:saml-provider/Example,"
            "arn:aws:iam::${accountid}:role/${role}"
        ),
    }
    with duckdb.connect(":memory:") as connection:
        _create_users_table(connection)
        connection.execute(
            "CREATE TABLE okta.groups (id VARCHAR, profile JSON, type VARCHAR, _embedded JSON)"
        )
        connection.execute(
            "INSERT INTO okta.groups VALUES (?, ?, 'OKTA_GROUP', '{}')",
            ["group-1", json.dumps({"name": "ReadOnly#000000000000"})],
        )
        connection.execute(
            "CREATE TABLE okta.applications (id VARCHAR, name VARCHAR, settings JSON)"
        )
        for app_id, pattern in (
            ("bad", r"(?{{role}}\w+)#(?{{accountid}}\d{3,1})"),
            ("good", r"(?{{role}}\w+)#(?{{accountid}}\d+)"),
        ):
            connection.execute(
                "INSERT INTO okta.applications VALUES (?, 'amazon_aws', ?)",
                [app_id, json.dumps({"app": common | {"groupFilter": pattern}})],
            )

        transforms_module.transforms(connection)

        assert connection.execute(
            "SELECT app_id, reason FROM okta.aws_group_mapping_plans ORDER BY app_id"
        ).fetchall() == [("bad", "group_filter_unsupported"), ("good", None)]
        assert connection.execute(
            "SELECT app_id, group_id FROM okta.aws_group_mapping"
        ).fetchall() == [("good", "group-1")]
