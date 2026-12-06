"""Plan AWS group mappings during Okta preprocessing.

This is the collector's first use of parameterized preprocessing SQL files. The group filter binds
`$part`, `$full`, `$captures` and `$end_anchored`. Each application supplies its
own filter, so DuckDB can reject one pattern and still process the other apps.
The inserts bind `$app_id` and `$reason` for an app plan, and `$app_id`,
`$group_id`, `$value` and `$reason` for a group result. Static SQL files run by
`transforms()` are the established pattern. Maintainer feedback on a better way
to bind parameters is welcome.
"""

import json
from functools import partial
from typing import Final

import duckdb

from openhound_okta.saml_aws_account_federation import (
    AwsFederationSettings,
    GroupFilter,
    GroupNameMatch,
    GroupRef,
    plan_group_mapping,
)
from openhound_okta.sql_queries import read_sql

APPLICATIONS_SQL: Final[str] = "71_aws_group_mapping_applications.sql"
APPLICATION_NAMES_SQL: Final[str] = "72_aws_group_mapping_application_names.sql"

AWS_GROUP_MAPPING_PARAMETERIZED_FILES: Final[tuple[str, str, str]] = (
    "75_aws_group_filter_matches.sql",
    "76_insert_aws_group_mapping_plan.sql",
    "77_insert_aws_group_mapping.sql",
)
"""Parameterized queries called by the group mapping step, outside static order."""

GROUP_FILTER_SQL, INSERT_PLAN_SQL, INSERT_GROUP_SQL = (
    AWS_GROUP_MAPPING_PARAMETERIZED_FILES
)


def group_filter_matches(
    con: duckdb.DuckDBPyConnection, schema: str, group_filter: GroupFilter
) -> list[GroupNameMatch] | None:
    """Match group names with one application's filter in four modes.

    Args:
        con: Connection holding the AWS input views.
        schema: Schema holding the collected Okta tables.
        group_filter: The application's pattern and capture names.

    Returns:
        Matches and names that cannot be proved. None if DuckDB rejects the filter.

    Raises:
        duckdb.Error: The query fails for a reason other than invalid input.
        OSError: The SQL file cannot be read.
    """
    query = read_sql(GROUP_FILTER_SQL, schema)
    try:
        rows = con.execute(
            query,
            {
                "part": group_filter.pattern,
                # Accepted patterns have balanced groups.
                "full": rf"\A(?:{group_filter.pattern})\z",
                "captures": list(group_filter.capture_names),
                "end_anchored": group_filter.end_anchored,
            },
        ).fetchall()
    except duckdb.InvalidInputException:
        return None
    return [
        GroupNameMatch(
            GroupRef(group_id, name, group_type, source_app),
            tuple((m["role"], m["accountid"]) if m else None for m in found),
            unprovable,
        )
        for group_id, name, group_type, source_app, unprovable, *found in rows
    ]


def aws_group_mapping(con: duckdb.DuckDBPyConnection, schema: str) -> None:
    """Fill the app plans and group values read by AWS Role materialization.

    Args:
        con: Connection holding the AWS input views and staging tables.
        schema: Schema holding the collected Okta tables.

    Raises:
        duckdb.Error: An input query or insert fails.
        OSError: A SQL file cannot be read.
    """
    applications: list[tuple[str, str | None]] = con.execute(
        read_sql(APPLICATIONS_SQL, schema)
    ).fetchall()
    application_names = frozenset(
        name
        for (name,) in con.execute(read_sql(APPLICATION_NAMES_SQL, schema)).fetchall()
    )
    matcher = partial(group_filter_matches, con, schema)
    groups: list[dict[str, str | None]] = []
    plans: list[dict[str, str | None]] = []
    for app_id, raw_settings in applications:
        parsed: object = json.loads(raw_settings) if raw_settings else None
        settings = AwsFederationSettings.from_app_settings(
            parsed if isinstance(parsed, dict) else None
        )
        if not settings.use_group_mapping:
            continue
        plan = plan_group_mapping(settings, application_names, matcher)
        plans.append({"app_id": app_id, "reason": plan.reason})
        groups.extend(
            {
                "app_id": app_id,
                "group_id": group.group_id,
                "value": group.value,
                "reason": group.reason,
            }
            for group in plan.groups
        )
    # DuckDB requires at least one parameter set for executemany.
    if plans:
        con.executemany(read_sql(INSERT_PLAN_SQL, schema), plans)
    if groups:
        con.executemany(read_sql(INSERT_GROUP_SQL, schema), groups)
