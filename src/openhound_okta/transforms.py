"""Run the collector's preprocessing SQL in its declared order."""

from typing import Final

import duckdb

from openhound_okta.saml_aws_group_mapping import aws_group_mapping
from openhound_okta.sql_queries import read_sql

DEFAULT_SCHEMA: Final[str] = "okta"
"""DuckDB schema the collection phase loads the Okta tables into."""

USERS_ID_INDEX_NAME: Final[str] = "users_id_idx"
"""Name of the non-unique users(id) index created by ensure_users_id_index."""

SQL_TRANSFORMS_FILES: Final[tuple[str, ...]] = (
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
)
"""Preprocessing SQL files to run before the AWS group mapping step.

The 11 and 2x files fill principals_with_admin_roles, one per admin source.
Okta lets only super admins manage users or groups that hold admin
privileges, whether a user holds the role directly or through an admin group,
so both kinds of user must be excluded from the targets of management edges.
The user sources overlap on purpose, so that a missing or truncated source
does not turn admins into valid edge targets: the privileged user inventory
(GET /api/v1/iam/assignees/users) is a single listing that ends on the first
failed page, and user_role_assignments is derived from it.

A resource that yielded no rows leaves no table, so the 05 file first creates
the admin source tables that are absent. The 70 file provides the
AWS input tables and views. The 73 and 74 files create the staging tables.
"""

AWS_ROLE_SOURCES_FILES: Final[tuple[str, str]] = (
    "80_aws_role_sources.sql",
    "81_aws_role_sources_index.sql",
)
"""Materialize and index the AWS Role evidence after group mapping."""

SAML_FILES: Final[tuple[str, ...]] = (
    "90_ensure_saml_inbound_tables.sql",
    "91_saml_inbound_users.sql",
    "92_saml_inbound_links.sql",
    "93_ensure_saml_outbound_tables.sql",
    "94_saml_group_assignment_sets.sql",
)
"""Complete the SAML tables, then group the inbound user and link rows and the
group assignments of each application."""


def ensure_users_id_index(
    con: duckdb.DuckDBPyConnection, schema: str = DEFAULT_SCHEMA
) -> bool:
    """Create the non-unique users(id) lookup index when it is absent.

    The convert phase issues many point lookups by user ID, so the index is
    created once before the other transforms run. An existing index with the
    expected definition is left untouched.

    Args:
        con: DuckDB connection to the collection database.
        schema: Schema holding the collected Okta tables.

    Returns:
        True when the index was created, False when it already existed.

    Raises:
        RuntimeError: An index with the reserved name exists but is defined on
            another table or column, or is unique.
        duckdb.Error: The users table is absent or the statement fails.
    """

    rows: list[tuple[str, str, str, bool, str]] = con.execute(
        """
        SELECT schema_name, table_name, index_name, is_unique, expressions
        FROM duckdb_indexes()
        WHERE schema_name = ?
          AND index_name = ?
        ORDER BY schema_name, table_name
        """,
        [schema, USERS_ID_INDEX_NAME],
    ).fetchall()
    if rows:
        expected: tuple[str, str, str, bool, str] = (
            schema,
            "users",
            USERS_ID_INDEX_NAME,
            False,
            "[id]",
        )
        if rows != [expected]:
            raise RuntimeError(
                f"incompatible DuckDB index named {USERS_ID_INDEX_NAME!r}: {rows!r}"
            )
        return False

    quoted_schema: str = schema.replace('"', '""')
    con.execute(f'CREATE INDEX {USERS_ID_INDEX_NAME} ON "{quoted_schema}".users(id)')
    return True


def transforms(con: duckdb.DuckDBPyConnection, schema: str = DEFAULT_SCHEMA) -> None:
    """Create the users index, then execute preprocessing SQL in declared order.

    Called once by the preproc phase after collection has loaded the raw
    tables. The order matters: the admin-principal staging table must exist
    before it is filled, and the non_admin_* tables read from it.

    Args:
        con: DuckDB connection to the collection database.
        schema: Schema holding the collected Okta tables.

    Raises:
        RuntimeError: See ensure_users_id_index.
        duckdb.Error: The users, groups, or applications table is absent
            or a statement fails.
    """
    ensure_users_id_index(con, schema)
    for filename in SQL_TRANSFORMS_FILES:
        con.execute(read_sql(filename, schema))
    aws_group_mapping(con, schema)
    for filename in AWS_ROLE_SOURCES_FILES:
        con.execute(read_sql(filename, schema))
    for filename in SAML_FILES:
        con.execute(read_sql(filename, schema))
