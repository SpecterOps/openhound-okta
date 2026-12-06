import json
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, NamedTuple
from urllib.parse import parse_qs, urlparse

import duckdb
from duckdb import DuckDBPyConnection
from duckdb import Error as DuckDBError
from openhound.core.lookup import LookupManager

from openhound_okta.saml_aws_account_federation import (
    AwsUserGroups,
    GroupAssignment,
    IncompleteReason,
    MappedGroup,
)
from openhound_okta.saml_group_expression import GroupSelector

USER_SAML_CONTEXT_CACHE_MAXSIZE = 128


@dataclass(frozen=True)
class InboundSamlProvider:
    """Agreed provider metadata and route references keyed by native ID."""

    name: str | None = None
    idp_type: str | None = None
    idp_status: str | None = None
    entity_id: str | None = None
    enabled: bool | None = None
    conflicts: tuple[str, ...] = ()
    issuer_expected: bool = False
    rule_expected: bool = False
    route_ids: frozenset[str] = frozenset()
    conflicting_route_ids: frozenset[str] = frozenset()
    diagnostics: tuple[str, ...] = ()


@dataclass(frozen=True)
class InboundSamlEvidence:
    """Independently agreed issuer, rule, and route rows for one provider."""

    issuer: str | None = None
    rule_expression: str | None = None
    routes: tuple[str, ...] = ()
    row_count: int = 1
    issuer_conflicts: bool = False
    rule_conflicts: bool = False
    rule_field_proven: bool = False
    provider: InboundSamlProvider | None = None


class InboundLinkProfile(NamedTuple):
    """The native link profile fields that supply assertion evidence."""

    email: str | None
    subject_name_id: str | None
    subject_name_qualifier: str | None
    ms_object_identifier: str | None


class InboundSamlLink(NamedTuple):
    """Agreed native link inputs and the bounds of the external ID evidence."""

    external_id: str | None
    last_external_id: str | None
    external_value_count: int
    external_id_conflicts: bool
    idp_url: str | None
    idp_subject_user_name_template: str | None
    profile: InboundLinkProfile
    conflicting_fields: tuple[str, ...] = ()


class InboundSamlAccount(NamedTuple):
    """One account's rule inputs and optional direct link to the provider."""

    id: str
    status: str | None
    login: str | None
    login_conflicts: bool = False
    link: InboundSamlLink | None = None
    has_native_link: bool = False
    status_conflicts: bool = False


def _normalize_user_profile(profile: Any) -> dict[str, Any] | None:
    if isinstance(profile, str):
        try:
            profile = json.loads(profile)
        except (json.JSONDecodeError, TypeError):
            return None
    return profile if isinstance(profile, dict) else None


class OktaLookup(LookupManager):
    def __init__(self, client: DuckDBPyConnection, schema: str = "okta"):
        super().__init__(client, schema)
        self.schema = schema
        self.client = client
        self.tenant_domain: str | None = None
        self.inbound_warning_counts: Counter[str] = Counter()
        self._emitted_inbound_provider_ids: set[str] = set()
        self._user_saml_context_cache: dict[
            str, tuple[str | None, dict[str, Any] | None]
        ] = {}

    def begin_inbound_conversion(self) -> None:
        """Reset the warning summary and provider deduplication for one run."""
        self.inbound_warning_counts.clear()
        self._emitted_inbound_provider_ids.clear()

    def include_inbound_provider(self, idp_id: str) -> bool:
        """Emit the agreed facts for each native provider once per conversion."""
        if idp_id in self._emitted_inbound_provider_ids:
            return False
        self._emitted_inbound_provider_ids.add(idp_id)
        return True

    @lru_cache
    def _table_exists(self, table_name: str) -> bool:
        row = self.client.execute(
            """SELECT 1 FROM information_schema.tables
               WHERE table_schema = ? AND table_name = ?
               LIMIT 1""",
            [self.schema, table_name],
        ).fetchone()
        return row is not None

    @lru_cache
    def _column_exists(self, table_name: str, column_name: str) -> bool:
        row = self.client.execute(
            """SELECT 1 FROM information_schema.columns
               WHERE table_schema = ? AND table_name = ? AND column_name = ?
               LIMIT 1""",
            [self.schema, table_name, column_name],
        ).fetchone()
        return row is not None

    @lru_cache
    def org_id(self) -> str | None:
        res = self._find_single_object(f"""SELECT id FROM {self.schema}.organization""")
        return res

    @lru_cache
    def has_role_permission(self, role_id: str, permission: str) -> bool:
        res = self._find_single_object(
            f"""SELECT label FROM {self.schema}.custom_role_permissions WHERE role_id = ? AND label = ?""",
            [role_id, permission],
        )
        return res is not None

    @lru_cache
    def custom_role_permissions(self, role_id: str) -> tuple[str, ...]:
        if not self._table_exists("custom_role_permissions"):
            return ()

        rows = self._find_all_objects(
            f"""SELECT label FROM {self.schema}.custom_role_permissions
                WHERE role_id = ?""",
            [role_id],
        )
        return tuple(label for (label,) in rows)

    @lru_cache
    def application_by_id(self, app_id: str) -> str | None:
        res = self._find_single_object(
            f"""SELECT id FROM {self.schema}.applications WHERE id = ?""",
            [app_id],
        )
        return res is not None

    @lru_cache
    def group_by_id(self, group_id: str) -> str | None:
        res = self._find_single_object(
            f"""SELECT id FROM {self.schema}.groups WHERE id = ?""",
            [group_id],
        )
        return res is not None

    @lru_cache
    def saml_group_assignment_group_ids(self, app_id: str) -> tuple[str, ...]:
        """Return one app's authoritative group assignments in canonical order."""

        try:
            rows = self._find_all_objects(
                f"""
                SELECT DISTINCT group_id
                FROM {self.schema}.group_assigned_apps
                WHERE id = ?
                ORDER BY group_id
                """,
                [app_id],
            )
        except DuckDBError as exc:
            raise RuntimeError(
                "SAML group eligibility conversion requires authoritative "
                "application-group assignments"
            ) from exc
        return tuple(group_id for (group_id,) in rows)

    @lru_cache
    def application_settings(self, app_id: str) -> str | None:
        res = self._find_single_object(
            f"""SELECT settings FROM {self.schema}.applications WHERE id = ?""",
            [app_id],
        )
        return res

    @lru_cache
    def application_name(self, app_id: str) -> str | None:
        return self._find_single_object(
            f"""SELECT name FROM {self.schema}.applications WHERE id = ?""",
            [app_id],
        )

    @lru_cache
    def all_groups(self):
        res = self._find_all_objects(f"""SELECT id FROM {self.schema}.groups""")
        return res

    @lru_cache
    def non_admin_groups(self):
        res = self._find_all_objects(
            f"""SELECT id FROM {self.schema}.non_admin_groups"""
        )
        return res

    @lru_cache
    def all_users(self):
        res = self._find_all_objects(f"""SELECT id FROM {self.schema}.users""")
        return res

    def iter_user_saml_accounts(
        self, idp_id: str, *, include_rule_accounts: bool
    ) -> Iterator[InboundSamlAccount]:
        """Stream one row per account with agreed state, login and link evidence."""
        cursor = self.client.cursor()
        try:
            # Providers without a rule only need rows with a native link.
            join = "FULL OUTER JOIN" if include_rule_accounts else "RIGHT JOIN"
            cursor.execute(
                f"""
                SELECT coalesce(u.id, l.id) AS account_id, u.status, u.login,
                       coalesce(u.login_conflicts, false), coalesce(u.status_conflicts, false),
                       l.id IS NOT NULL, l.supports_direct,
                       l.first_external_id, l.last_external_id, l.external_value_count,
                       l.external_id_conflicts, l.idp_url, l.subject_template,
                       l.email, l.subject_name_id, l.subject_name_qualifier,
                       l.ms_object_identifier, l.conflicting_fields
                FROM {self.schema}.saml_inbound_users u
                {join} (SELECT * FROM {self.schema}.saml_inbound_links WHERE idp_id = ?) l
                    ON u.id = l.id
                ORDER BY account_id
                """,
                [idp_id],
            )
            while rows := cursor.fetchmany(1000):
                for (
                    account_id,
                    status,
                    login,
                    conflicts,
                    state_conflicts,
                    has_link,
                    supports_direct,
                    external_id,
                    last_external_id,
                    external_value_count,
                    external_id_conflicts,
                    idp_url,
                    subject_template,
                    email,
                    subject_name_id,
                    subject_name_qualifier,
                    ms_object_identifier,
                    conflicting_fields,
                ) in rows:
                    link = None
                    if supports_direct:
                        link = InboundSamlLink(
                            external_id,
                            last_external_id,
                            external_value_count,
                            external_id_conflicts,
                            idp_url,
                            subject_template,
                            InboundLinkProfile(
                                email,
                                subject_name_id,
                                subject_name_qualifier,
                                ms_object_identifier,
                            ),
                            tuple(conflicting_fields),
                        )
                    yield InboundSamlAccount(
                        account_id,
                        status,
                        login,
                        conflicts,
                        link,
                        has_link,
                        state_conflicts,
                    )
        finally:
            cursor.close()

    @lru_cache
    def inbound_saml_evidence(self, idp_id: str) -> InboundSamlEvidence:
        """Read inbound facts and retain fields on which the rows agree."""
        rows = self.client.execute(
            f"""
            SELECT issuer_entity_id, rule_expression, routes, rule_field_proven,
                   name, idp_type, idp_status, entity_id, enabled, conflicts,
                   issuer_expected, rule_expected, route_id_lists, diagnostics
            FROM {self.schema}.saml_inbound_evidence WHERE idp_id = ?
            """,
            [idp_id],
        ).fetchall()
        if not rows:
            return InboundSamlEvidence(row_count=0)
        (
            issuer,
            expression,
            routes,
            _,
            name,
            idp_type,
            idp_status,
            entity_id,
            enabled,
            conflicts,
            issuer_expected,
            rule_expected,
            route_id_lists,
            diagnostics,
        ) = rows[0]
        issuer_conflicts = any(row[0] != issuer for row in rows)
        rule_conflicts = any(row[1] != expression for row in rows)
        agreed_routes = set(routes or ())
        for row in rows[1:]:
            agreed_routes.intersection_update(row[2] or ())
        route_ids = frozenset(route_id_lists[0])
        for route_list in route_id_lists[1:]:
            route_ids = route_ids.intersection(route_list)
        all_route_ids = frozenset(
            route_id for route_list in route_id_lists for route_id in route_list
        )
        return InboundSamlEvidence(
            issuer=None if issuer_conflicts else issuer,
            rule_expression=None if rule_conflicts else expression,
            routes=tuple(sorted(agreed_routes)),
            row_count=len(rows),
            issuer_conflicts=issuer_conflicts,
            rule_conflicts=rule_conflicts,
            rule_field_proven=all(row[3] for row in rows),
            provider=InboundSamlProvider(
                name,
                idp_type,
                idp_status,
                entity_id,
                enabled,
                tuple(conflicts),
                issuer_expected,
                rule_expected,
                route_ids,
                all_route_ids - route_ids,
                tuple(diagnostics),
            ),
        )

    @lru_cache
    def user_status(self, user_id: str) -> str | None:
        try:
            return self._find_single_object(
                f"""SELECT status FROM {self.schema}.users WHERE id = ?""",
                [user_id],
            )
        except DuckDBError:
            return None

    @lru_cache
    def user_profile(self, user_id: str) -> dict[str, Any] | None:
        try:
            profile = self._find_single_object(
                f"""SELECT profile FROM {self.schema}.users WHERE id = ?""",
                [user_id],
            )
        except DuckDBError:
            return None
        return _normalize_user_profile(profile)

    def user_saml_context(
        self, user_id: str
    ) -> tuple[str | None, dict[str, Any] | None] | None:
        """Return source-user lifecycle and profile in one point statement."""

        cached = self._user_saml_context_cache.get(user_id)
        if cached is not None:
            # Reinsert cache hits so the first entry remains the least recently used.
            del self._user_saml_context_cache[user_id]
            self._user_saml_context_cache[user_id] = cached
            return cached

        try:
            row = self.client.execute(
                f"""SELECT status, profile
                    FROM {self.schema}.users
                    WHERE id = ?""",
                [user_id],
            ).fetchone()
        except DuckDBError:
            return None
        if row is None:
            return None

        status, profile = row
        context = status, _normalize_user_profile(profile)
        if len(self._user_saml_context_cache) >= USER_SAML_CONTEXT_CACHE_MAXSIZE:
            oldest_user_id = next(iter(self._user_saml_context_cache))
            del self._user_saml_context_cache[oldest_user_id]
        self._user_saml_context_cache[user_id] = context
        return context

    @lru_cache
    def saml_claim_mappings(self, app_id: str) -> tuple[dict[str, Any], ...]:
        try:
            available_columns = {
                row[0]
                for row in self._find_all_objects(
                    f"""DESCRIBE {self.schema}.saml_claim_mappings"""
                )
            }
        except DuckDBError:
            return ()
        required_columns = {
            "id",
            "app_id",
            "claim_name",
            "mapping_type",
            "claim_type",
            "expression",
        }
        if not required_columns <= available_columns:
            return ()
        selected_columns = [
            column
            for column in (
                "id",
                "claim_name",
                "mapping_type",
                "mapping_origin",
                "claim_type",
                "source_property",
                "expression",
                "name_id_format",
                "format",
                "format_was_omitted",
                "name_format",
                "name_format_was_omitted",
            )
            if column in available_columns
        ]
        rows = self._find_all_objects(
            f"""
            SELECT {", ".join(selected_columns)}
            FROM {self.schema}.saml_claim_mappings
            WHERE app_id = ?
            ORDER BY TRY_CAST(regexp_extract(id, '([0-9]+)$', 1) AS INTEGER), id
            """,
            [app_id],
        )
        return tuple(dict(zip(selected_columns, row, strict=True)) for row in rows)

    @lru_cache
    def _group_candidates(
        self, selector: GroupSelector, group: str
    ) -> tuple[tuple[str, int | None], ...] | None:
        """Return (group ID, member count) for each group a test could name.

        None means the test cannot be resolved to one group: two groups share
        the name, the name differs from the group's only in letter case (Okta
        does not document the case rule), or the groups table is unreadable.
        """

        column = (
            "id"
            if selector == "id"
            else "lower(json_extract_string(profile, '$.name'))"
        )
        # Query the client directly: _find_all_objects turns a failed query
        # into an empty result, which would read as "no such group".
        try:
            rows = self.client.execute(
                f"""
                SELECT id, json_extract_string(profile, '$.name'),
                    COALESCE(
                        TRY_CAST(json_extract_string(_embedded, '$.stats.usersCount') AS BIGINT),
                        TRY_CAST(json_extract_string(_embedded, '$.stats.users_count') AS BIGINT)
                    )
                FROM {self.schema}.groups
                WHERE {column} = {"?" if selector == "id" else "lower(?)"}
                """,
                [group],
            ).fetchall()
        except DuckDBError:
            return None
        if selector == "name" and (
            len(rows) > 1 or any(name != group for _, name, _ in rows)
        ):
            return None
        return tuple((group_id, count) for group_id, _, count in rows)

    # Unbounded: keys are the distinct groups named in Role expressions.
    @lru_cache(maxsize=None)
    def _group_member_ids(self, group_id: str) -> frozenset[str] | None:
        """Read one group's collected member IDs with a single scan.

        The table has no index, so one cached read per group replaces a scan per
        user. None means the table is unreadable.
        """

        try:
            rows = self.client.execute(
                f"""SELECT DISTINCT id FROM {self.schema}.group_memberships
                    WHERE group_id = ?""",
                [group_id],
            ).fetchall()
        except DuckDBError:
            return None
        return frozenset(member_id for (member_id,) in rows)

    def user_group_membership(
        self, user_id: str, selector: GroupSelector, group: str
    ) -> bool | None:
        """Tell whether a user is in the one group a SAML test names.

        Returns None, never False, when the collected data cannot prove the
        answer. Membership is proven only when the collected members of the
        group equal the member count Okta reports for it.
        """

        candidates = self._group_candidates(selector, group)
        if candidates is None:
            return None
        if not candidates:
            return False  # the full group listing has no such group
        if len(candidates) != 1:  # a repeated group ID is not one group
            return None
        ((group_id, reported_count),) = candidates
        if reported_count is None:
            return None
        if reported_count == 0:
            return False
        members = self._group_member_ids(group_id)
        if members is None or len(members) != reported_count:
            return None
        return user_id in members

    def aws_user_groups(self, app_id: str, user_id: str) -> AwsUserGroups | None:
        """Return the group data for one user's AWS Role value, None if unreadable.

        Reads one row of `aws_role_sources`, made by the `preproc` transform.
        """

        try:
            rows = self.client.execute(
                f"""SELECT app_id, assigned, mapped, assigned_unproven,
                        mapped_unproven, mapping_reason
                    FROM {self.schema}.aws_role_sources
                    WHERE user_id = ?""",
                [user_id],
            ).fetchall()
        except DuckDBError:
            return None
        # The table is indexed by user only, so the application is chosen here.
        row = next((row[1:] for row in rows if row[0] == app_id), None)
        if row is None:
            return None
        assigned, mapped, assigned_unproven, mapped_unproven, mapping_reason = row
        assignments = []
        for item in assigned or ():
            profile = _normalize_user_profile(item["profile"]) or {}
            assignments.append(
                GroupAssignment(
                    group_id=item["group_id"],
                    role=profile.get("role"),
                    saml_roles=profile.get("samlRoles"),
                )
            )
        return AwsUserGroups(
            assigned=tuple(assignments),
            mapped=tuple(
                MappedGroup(
                    item["group_id"],
                    item["value"],
                    IncompleteReason(item["reason"]) if item["reason"] else None,
                    item["assigned"],
                )
                for item in mapped or ()
            ),
            assigned_unproven=assigned_unproven,
            mapped_unproven=mapped_unproven,
            mapping_reason=IncompleteReason(mapping_reason) if mapping_reason else None,
        )

    @lru_cache
    def non_admin_users(self):
        res = self._find_all_objects(
            f"""SELECT id FROM {self.schema}.non_admin_users"""
        )
        return res

    @lru_cache
    def all_api_services(self) -> list[str]:
        """Return the IDs of all collected API service integrations.

        Returns:
            API service integration IDs in collection order. Empty when the
            api_services table is absent because the collector's admin role
            cannot read API service integrations.
        """
        if not self._table_exists("api_services"):
            return []
        rows = self._find_all_objects(f"""SELECT id FROM {self.schema}.api_services""")
        return [api_service_id for (api_service_id,) in rows]

    @lru_cache
    def all_applications(self):
        res = self._find_all_objects(f"""SELECT id FROM {self.schema}.applications""")
        return res

    @lru_cache
    def non_admin_apps(self):
        res = self._find_all_objects(f"""SELECT id FROM {self.schema}.non_admin_apps""")
        return res

    @lru_cache
    def has_role_assignments(self, principal_id: str, principal_type: str) -> bool:
        try:
            res = self._find_single_object(
                f"""SELECT id FROM {self.schema}.principals_with_admin_roles
                    WHERE id = ? AND principal_type = ?""",
                [principal_id, principal_type],
            )
        except duckdb.CatalogException:
            return False

        return bool(res)

    @lru_cache
    def user_authentication_factors_count(self, user_id: str) -> int | None:
        """Active factor count, or None when factors were not collected.

        The collector writes a scope-marker row (NULL factor id) for every
        privileged user it covered, so an absent user means "not collected"
        rather than "no factors".

        Args:
            user_id: Okta user ID to look up.

        Returns:
            Number of factors usable for MFA (0 for a covered user without
            any), or None when the user's factors were never collected.
        """
        if not self._table_exists("user_factors"):
            return None

        # Okta factor statuses: ACTIVE, DISABLED, ENROLLED, EXPIRED, INACTIVE,
        # NOT_SETUP, and PENDING_ACTIVATION. Okta does not document how each
        # state affects sign-in, so only ACTIVE - the one state known to be
        # usable for MFA verification - is counted. Counting any of the others
        # could hide a privileged user without working MFA behind e.g. an
        # expired or pending factor.
        row = self.client.execute(
            f"""SELECT COUNT(*), COUNT(id) FILTER (WHERE status = 'ACTIVE')
                FROM {self.schema}.user_factors
                WHERE user_id = ?""",
            [user_id],
        ).fetchone()
        if not row or int(row[0]) == 0:
            return None
        return int(row[1])

    @lru_cache
    def application_ids_by_name(self, app_name: str):
        res = self._find_all_objects(
            f"""SELECT id FROM {self.schema}.applications WHERE name = ?""",
            [app_name],
        )
        return res

    @lru_cache
    def api_service_ids_by_name(self, app_name: str) -> list[str]:
        """Return the IDs of API service integrations with a given type name.

        Args:
            app_name: OIN catalog name matched against the integration type.

        Returns:
            Matching API service integration IDs in collection order. Empty
            when nothing matches or the api_services table is absent because
            the collector's admin role cannot read API service integrations.
        """
        if not self._table_exists("api_services"):
            return []
        rows = self._find_all_objects(
            f"""SELECT id FROM {self.schema}.api_services WHERE type = ?""",
            [app_name],
        )
        return [api_service_id for (api_service_id,) in rows]

    @lru_cache
    def application_secret_ids(self, app_id: str):
        secret_ids = set(self._ids_by_value("application_secrets", "app_id", app_id))
        secret_ids.update(self._ids_by_value("api_service_secrets", "app_id", app_id))
        return tuple((secret_id,) for secret_id in sorted(secret_ids))

    @lru_cache
    def application_oauth_scopes(self, app_id: str) -> tuple[str, ...]:
        """Return the OAuth 2.0 scope IDs granted to an application.

        Args:
            app_id: Okta application ID.

        Returns:
            Granted scope IDs. Empty when the application has no grants or
            the application_grants table is absent because the collector's
            admin role cannot read app grants.
        """
        if not self._table_exists("application_grants"):
            return ()
        try:
            rows = self._find_all_objects(
                f"""SELECT scope_id FROM {self.schema}.application_grants
                    WHERE app_id = ?
                      AND scope_id IS NOT NULL
                      AND TRIM(scope_id) <> ''""",
                [app_id],
            )
        except duckdb.CatalogException:
            return ()

        return tuple(scope_id for (scope_id,) in rows)

    @lru_cache
    def application_domain_sid(self, app_id: str) -> str | None:
        sid_queries = (
            f"""SELECT COALESCE(
                    json_extract_string(profile, '$.objectSid'),
                    json_extract_string(profile, '$.object_sid')
                )
                FROM {self.schema}.application_users
                WHERE app_id = ?
                  AND sync_state = 'SYNCHRONIZED'
                  AND COALESCE(
                    json_extract_string(profile, '$.objectSid'),
                    json_extract_string(profile, '$.object_sid')
                  ) IS NOT NULL
                LIMIT 1""",
            f"""SELECT COALESCE(
                    json_extract_string(profile, '$.objectSid'),
                    json_extract_string(profile, '$.object_sid')
                )
                FROM {self.schema}.groups
                WHERE COALESCE(
                    json_extract_string(source, '$.id'),
                    json_extract_string(source, '$.source_id')
                  ) = ?
                  AND COALESCE(
                    json_extract_string(profile, '$.objectSid'),
                    json_extract_string(profile, '$.object_sid')
                  ) IS NOT NULL
                LIMIT 1""",
        )
        for query in sid_queries:
            try:
                object_sid = self._find_single_object(query, [app_id])
            except duckdb.CatalogException:
                continue

            if object_sid and "-" in object_sid:
                return object_sid.rsplit("-", 1)[0]

        return None

    @lru_cache
    def resource_set_application_ids(self, resource_set_id: str):
        return self._resource_set_ids_in_table(resource_set_id, "applications")

    @lru_cache
    def resource_set_non_admin_application_ids(self, resource_set_id: str):
        resource_set_apps = set(self.resource_set_application_ids(resource_set_id))
        non_admin_apps = {app_id for (app_id,) in self.non_admin_apps()}
        return tuple(sorted(resource_set_apps & non_admin_apps))

    @lru_cache
    def resource_set_user_ids(self, resource_set_id: str):
        return self._resource_set_ids_in_table(resource_set_id, "users")

    @lru_cache
    def resource_set_non_admin_user_ids(self, resource_set_id: str):
        resource_set_users = set(self.resource_set_user_ids(resource_set_id))
        non_admin_users = {user_id for (user_id,) in self.non_admin_users()}
        return tuple(sorted(resource_set_users & non_admin_users))

    @lru_cache
    def resource_set_group_ids(self, resource_set_id: str):
        return self._resource_set_ids_in_table(resource_set_id, "groups")

    @lru_cache
    def resource_set_non_admin_group_ids(self, resource_set_id: str):
        resource_set_groups = set(self.resource_set_group_ids(resource_set_id))
        non_admin_groups = {group_id for (group_id,) in self.non_admin_groups()}
        return tuple(sorted(resource_set_groups & non_admin_groups))

    @lru_cache
    def group_user_ids(self, group_ids: tuple[str, ...]):
        user_ids: set[str] = set()
        for group_id in group_ids:
            rows = self._find_all_objects(
                f"""SELECT id FROM {self.schema}.group_memberships WHERE group_id = ?""",
                [group_id],
            )
            user_ids.update(user_id for (user_id,) in rows)
        return tuple(sorted(user_ids))

    @lru_cache
    def role_assignment_exists(self, role_assignment_id: str, assignee_id: str) -> bool:
        for table in (
            "user_role_assignments",
            "group_role_assignments",
            "client_role_assignments",
        ):
            try:
                result = self._find_single_object(
                    f"""SELECT id FROM {self.schema}.{table}
                        WHERE id = ? AND source_id = ?""",
                    [role_assignment_id, assignee_id],
                )
            except duckdb.CatalogException:
                continue

            if result:
                return True

        return False

    @lru_cache
    def role_assignment_resource_set_ids(
        self, role_assignment_id: str, assignee_id: str
    ) -> tuple[str, ...]:
        try:
            rows = self._find_all_objects(
                f"""SELECT resource_set_id FROM {self.schema}.resource_set_role_assignments
                    WHERE id = ? AND assignee_id = ?""",
                [role_assignment_id, assignee_id],
            )
        except duckdb.CatalogException:
            return ()

        return tuple(sorted({resource_set_id for (resource_set_id,) in rows}))

    @lru_cache
    def resource_set_member_ids(self, resource_set_id: str) -> tuple[str, ...]:
        try:
            rows = self._find_all_objects(
                f"""SELECT json_extract_string(_links, '$.self.href'), orn
                    FROM {self.schema}.resources
                    WHERE resource_set_id = ?""",
                [resource_set_id],
            )
        except duckdb.CatalogException:
            return ()

        resource_ids: set[str] = set()
        for resource_url, orn in rows:
            resolved_ids = (
                self.resolve_resource_url(resource_url)
                if resource_url
                else self.resolve_resource_orn(orn)
            )
            resource_ids.update(resolved_ids)
        return tuple(sorted(resource_ids))

    @staticmethod
    def resource_member_group_id(
        resource_url: str | None, orn: str | None
    ) -> str | None:
        """Return the group ID when a resource set member refers to a group's users.

        Okta lets a resource set contain the members of a group instead of the
        group itself. Such resources are exposed as ``/api/v1/groups/{id}/users``
        URLs or ``...:groups:{id}:contained_resources`` ORNs. The URL takes
        precedence when it is present, matching the resolution order used for
        the member IDs.

        Args:
            resource_url: Self link of the resource set member from the Okta API,
                for example ``https://example.okta.com/api/v1/groups/00g1/users``.
                When provided, the ORN is ignored, even if the URL does not match.
            orn: Okta Resource Name of the resource set member, for example
                ``orn:okta:directory:00o1:groups:00g1:contained_resources``.
                Used only when no URL is available.

        Returns:
            The Okta group ID whose members the resource refers to, or ``None``
            when the resource refers to any other object or collection.
        """
        if resource_url:
            path = urlparse(resource_url).path.rstrip("/")
            if path.startswith("/api/v1/groups/") and path.endswith("/users"):
                segments = path.split("/")
                if len(segments) == 6 and segments[4]:
                    return segments[4]
            return None

        if not orn:
            return None

        split_orn = orn.split(":")
        if (
            len(split_orn) >= 3
            and split_orn[-1] == "contained_resources"
            and split_orn[-3] == "groups"
            and split_orn[-2]
        ):
            return split_orn[-2]
        return None

    @lru_cache
    def resolve_resource_url(self, resource_url: str | None) -> tuple[str, ...]:
        """Resolve an Okta resource set member URL the same way OktaHound does."""
        if not resource_url:
            return ()

        parsed_url = urlparse(resource_url)
        path = parsed_url.path.rstrip("/") or "/"

        # All users
        if path == "/api/v1/users":
            return self._all_ids("users")
        # A single user
        if path.startswith("/api/v1/users/"):
            return self._existing_ids("users", path.rsplit("/", 1)[-1])

        # All groups
        if path == "/api/v1/groups":
            return self._all_ids("groups")
        # Members of a group ("Users in group" in the Admin Console). The group
        # itself is not in scope, only its current members are.
        if path.startswith("/api/v1/groups/") and path.endswith("/users"):
            group_id = path.split("/")[-2]
            return self.group_user_ids((group_id,))
        # A single group
        if path.startswith("/api/v1/groups/"):
            return self._existing_ids("groups", path.rsplit("/", 1)[-1])

        if path == "/api/v1/apps":
            # All applications and API service integrations
            if not parsed_url.query:
                return self._all_apps_and_integrations()

            # All instances of one OIN application type, e.g. ?filter=name eq
            # "githubcloud", covering both applications and API service
            # integrations of that type
            app_type = self._app_type_from_filter(parsed_url.query)
            if app_type:
                return self._apps_and_integrations_by_type(app_type)
            return ()
        # A single application or API service integration
        if path.startswith("/api/v1/apps/"):
            app_id = path.rsplit("/", 1)[-1]
            return tuple(
                sorted(
                    set(self._existing_ids("applications", app_id))
                    | set(self._existing_ids("api_services", app_id))
                )
            )

        # All authorization servers
        if path == "/api/v1/authorizationServers":
            return self._all_ids("authorization_servers")
        # A single authorization server
        if path.startswith("/api/v1/authorizationServers/"):
            return self._existing_ids("authorization_servers", path.rsplit("/", 1)[-1])

        # All devices, returned by their graph IDs
        if path == "/api/v1/devices":
            return self._all_ids("devices")
        # A single device, returned by its graph ID
        if path.startswith("/api/v1/devices/"):
            return self._existing_ids("devices", path.rsplit("/", 1)[-1])

        # All identity providers
        if path == "/api/v1/idps":
            return self._all_ids("identity_providers")
        # A single identity provider
        if path.startswith("/api/v1/idps/"):
            return self._existing_ids("identity_providers", path.rsplit("/", 1)[-1])

        if path == "/api/v1/policies":
            # All policies of one type in the form documented by Okta, e.g.
            # /api/v1/policies?type=ACCESS_POLICY. Observed API responses use
            # the path form handled below instead, but accept both.
            policy_type = parse_qs(parsed_url.query).get("type", [None])[0]
            if policy_type:
                return self._ids_by_value("policies", "type", policy_type)
            # All policies
            return self._all_ids("policies")
        # All policies of one type in the form actually returned by the Okta
        # API, e.g. /api/v1/policies/ACCESS_POLICY. Okta never references
        # individual policies by ID in resource sets.
        if path.startswith("/api/v1/policies/"):
            return self._ids_by_value("policies", "type", path.rsplit("/", 1)[-1])

        # Unsupported resource type, e.g. SSF receivers or Workflows
        return ()

    @lru_cache
    def resolve_resource_orn(self, orn: str | None) -> tuple[str, ...]:
        """Resolve the graph node IDs that a resource set member ORN refers to.

        This is the fallback for older payloads that do not expose a self URL;
        ``resolve_resource_url`` is preferred whenever a URL is available.
        The ORN is matched against the collected data, so only objects present
        in the lookup database are returned.

        Supported ORN shapes:

        * ``...:groups:{groupId}:contained_resources`` resolves to the current
          members of the group.
        * ``...:{collection}`` resolves to every collected object of that
          type. Supported collections are ``users``, ``groups``, ``apps``,
          ``devices``, ``authorization_servers``, ``identity_provider`` and
          ``policies``.
        * ``...:apps:{appType}`` resolves to every application and API
          service integration of that OIN type.
        * ``...:policies:{policyType}`` resolves to every policy of that type.
        * ``...:{collection}:{id}`` resolves to that single object when it was
          collected. For ``apps`` the ID follows the app type, and both OIN
          applications and API service integrations are searched.

        Args:
            orn: Okta Resource Name of the resource set member, for example
                ``orn:okta:directory:00o1:users:00u1``. ``None`` or an empty
                string resolves to nothing.

        Returns:
            Sorted, de-duplicated graph node IDs of the referenced objects.
            Devices are returned by their graph ID rather than their Okta ID.
            Empty when the ORN is not supported or none of the referenced
            objects were collected.
        """
        if not orn:
            return ()

        # Members of a group, e.g.
        # orn:okta:directory:00o1:groups:00g1:contained_resources
        # The group itself is not in scope, only its current members are.
        member_group_id = self.resource_member_group_id(None, orn)
        if member_group_id is not None:
            return self.group_user_ids((member_group_id,))

        # Every other supported ORN has the form
        # orn:{partition}:{service}:{orgId}:{objectType}[:{appType}][:{objectId}]
        split_orn = orn.split(":")

        # A whole collection, e.g.
        # orn:okta:directory:00o1:users        (all users)
        # orn:okta:idp:00o1:apps               (all apps and API service integrations)
        # orn:okta:idp:00o1:identity_provider  (all identity providers)
        resource_collections = {
            "users": self._all_ids("users"),
            "groups": self._all_ids("groups"),
            "apps": self._all_apps_and_integrations(),
            "devices": self._all_ids("devices"),
            "authorization_servers": self._all_ids("authorization_servers"),
            "identity_provider": self._all_ids("identity_providers"),
            "policies": self._all_ids("policies"),
        }
        if split_orn[-1] in resource_collections:
            return resource_collections[split_orn[-1]]

        # All instances of one OIN application type, e.g.
        # orn:okta:idp:00o1:apps:githubcloud
        # Both applications and API service integrations of that type match.
        if len(split_orn) == 6 and split_orn[4] == "apps":
            return self._apps_and_integrations_by_type(split_orn[5])

        # All policies of one type, e.g.
        # orn:okta:idp:00o1:policies:ACCESS_POLICY
        # Okta never references individual policies in resource sets.
        if len(split_orn) == 6 and split_orn[4] == "policies":
            return self._ids_by_value("policies", "type", split_orn[5])

        # A single object referenced by its ID, e.g.
        # orn:okta:directory:00o1:groups:00g1           (a group)
        # orn:okta:idp:00o1:identity_provider:0oa1      (an identity provider)
        # orn:okta:idp:00o1:apps:githubcloud:0oa2       (an app; the type precedes
        #                                                the ID)
        target_id = split_orn[-1]
        for resource_type, table_names in {
            "users": ("users",),
            "groups": ("groups",),
            "apps": ("applications", "api_services"),
            "devices": ("devices",),
            "authorization_servers": ("authorization_servers",),
            "identity_provider": ("identity_providers",),
        }.items():
            if resource_type not in split_orn[:-1]:
                continue

            resource_ids: set[str] = set()
            for table_name in table_names:
                resource_ids.update(self._existing_ids(table_name, target_id))
            return tuple(sorted(resource_ids))

        # Unsupported resource, e.g.
        # orn:okta:iam:00o1:contained_resources  (IAM resources)
        # orn:okta:support:00o1:cases            (support cases)
        # orn:okta:workflow:00o1:flows           (Workflows)
        # orn:okta:idp:00o1:customizations       (customizations)
        return ()

    def _resource_set_ids_in_table(
        self, resource_set_id: str, table_name: str
    ) -> tuple[str, ...]:
        member_ids = set(self.resource_set_member_ids(resource_set_id))
        return tuple(sorted(member_ids & set(self._all_ids(table_name))))

    @lru_cache
    def _all_ids(self, table_name: str) -> tuple[str, ...]:
        if not self._table_exists(table_name):
            return ()
        if table_name == "devices":
            return self._device_graph_ids()
        rows = self._find_all_objects(f"""SELECT id FROM {self.schema}.{table_name}""")
        return tuple(sorted({resource_id for (resource_id,) in rows}))

    @lru_cache
    def _existing_ids(self, table_name: str, resource_id: str) -> tuple[str, ...]:
        if not self._table_exists(table_name):
            return ()
        if table_name == "devices":
            graph_id = self.device_graph_id_by_okta_id(resource_id)
            return (graph_id,) if graph_id else ()
        rows = self._find_all_objects(
            f"""SELECT id FROM {self.schema}.{table_name} WHERE id = ?""",
            [resource_id],
        )
        return tuple(sorted({row_id for (row_id,) in rows}))

    @lru_cache
    def _ids_by_value(
        self, table_name: str, column_name: str, value: str
    ) -> tuple[str, ...]:
        if not self._table_exists(table_name):
            return ()
        rows = self._find_all_objects(
            f"""SELECT id FROM {self.schema}.{table_name} WHERE {column_name} = ?""",
            [value],
        )
        return tuple(sorted({resource_id for (resource_id,) in rows}))

    @lru_cache
    def _all_apps_and_integrations(self) -> tuple[str, ...]:
        return tuple(
            sorted(
                set(self._all_ids("applications")) | set(self._all_ids("api_services"))
            )
        )

    @lru_cache
    def _apps_and_integrations_by_type(self, app_type: str) -> tuple[str, ...]:
        return tuple(
            sorted(
                set(self._ids_by_value("applications", "name", app_type))
                | set(self._ids_by_value("api_services", "type", app_type))
            )
        )

    @staticmethod
    def _app_type_from_filter(query: str) -> str | None:
        filter_value = parse_qs(query).get("filter", [None])[0]
        if not filter_value:
            return None

        match = re.fullmatch(r'name eq "([^"]+)"', filter_value)
        return match.group(1) if match else None

    @lru_cache
    def all_policies(self):
        res = self._find_all_objects(f"""SELECT id FROM {self.schema}.policies""")
        return res

    @lru_cache
    def all_identity_providers(self):
        res = self._find_all_objects(
            f"""SELECT id FROM {self.schema}.identity_providers"""
        )
        return res

    @lru_cache
    def all_auth_servers(self):
        res = self._find_all_objects(
            f"""SELECT id FROM {self.schema}.authorization_servers"""
        )
        return res

    @lru_cache
    def all_devices(self):
        return tuple((device_id,) for device_id in self._device_graph_ids())

    @lru_cache
    def _device_graph_ids(self) -> tuple[str, ...]:
        if not self._table_exists("devices"):
            return ()

        profile_expr = (
            "json_extract_string(profile, '$.udid')"
            if self._column_exists("devices", "profile")
            else "NULL"
        )
        rows = self._find_all_objects(
            f"""SELECT id, {profile_expr} FROM {self.schema}.devices"""
        )
        return tuple(
            sorted(
                {
                    self._device_graph_id(okta_device_id, udid)
                    for okta_device_id, udid in rows
                }
            )
        )

    @lru_cache
    def device_graph_id_by_okta_id(self, okta_device_id: str) -> str | None:
        if not self._table_exists("devices"):
            return None

        profile_expr = (
            "json_extract_string(profile, '$.udid')"
            if self._column_exists("devices", "profile")
            else "NULL"
        )
        rows = self._find_all_objects(
            f"""SELECT id, {profile_expr} FROM {self.schema}.devices WHERE id = ?""",
            [okta_device_id],
        )
        if not rows:
            return None

        device_id, udid = rows[0]
        return self._device_graph_id(device_id, udid)

    def _device_graph_id(self, okta_device_id: str, udid: str | None) -> str:
        from openhound_okta.models.device import device_graph_id

        return device_graph_id(okta_device_id, udid, self.tenant_domain)

    @lru_cache
    def manager_id(self, manager_login: str):
        res = self._find_single_object(
            f"""SELECT id FROM {self.schema}.users WHERE json_extract_string(profile, '$.login') = ?""",
            [manager_login],
        )
        return res
