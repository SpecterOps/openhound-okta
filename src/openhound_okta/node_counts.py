"""Projected node counts for node_counts_only collections."""

from collections import Counter
from collections.abc import Mapping
from typing import Final

from openhound_okta.kinds import nodes as nk

# Collected table -> kind of the node each of its rows becomes. A
# node_counts_only collection selects exactly these tables; every other
# resource only feeds edges or node properties. Role assignments are left out
# on purpose: they are few, and counting them costs one request per privileged
# principal.
COUNTED_NODE_KINDS: Final[dict[str, str]] = {
    "organization": nk.ORG,
    "users": nk.USER,
    "groups": nk.GROUP,
    "devices": nk.DEVICE,
    "realms": nk.REALM,
    "agent_pools": nk.AGENT_POOL,
    "agents": nk.AGENT,
    "applications": nk.APPLICATION,
    "application_jwks": nk.JWK,
    "application_secrets": nk.CLIENT_SECRET,
    "api_services": nk.INTEGRATION,
    "api_service_secrets": nk.CLIENT_SECRET,
    "api_tokens": nk.API_TOKEN,
    "authorization_servers": nk.AUTH_SERVER,
    "resource_sets": nk.RESOURCE_SET,
    "custom_roles": nk.CUSTOM_ROLE,
    "built_in_roles": nk.ROLE,
    "policies": nk.POLICY,
    "identity_providers": nk.IDP,
    "saml_federation_providers": nk.SAML_FEDERATION_PROVIDER,
    "saml_issuers": nk.SAML_ISSUER,
    "saml_assertion_consumer_services": nk.SAML_ASSERTION_CONSUMER_SERVICE,
    "saml_claim_mappings": nk.SAML_CLAIM_MAPPING,
    "saml_service_providers": nk.SAML_SERVICE_PROVIDER,
    "saml_account_resolution_rules": nk.SAML_ACCOUNT_RESOLUTION_RULE,
    "saml_account_resolution_fields": nk.SAML_ACCOUNT_RESOLUTION_FIELD,
    "saml_trusted_issuers": nk.SAML_ISSUER,
    "saml_sp_assertion_consumer_services": nk.SAML_ASSERTION_CONSUMER_SERVICE,
}

_TOTAL_LABEL: Final[str] = "Estimated node count:"


def print_projected_nodes(row_counts: Mapping[str, int]) -> None:
    """Print the projected node count per kind, followed by the total.

    Each row of a node-bearing table becomes one node during conversion, so
    the row counts of a collection stand in for the node counts of the graph
    without running preproc or convert.

    Kinds without any rows are left out. Example output (kinds elided)::

        Okta_User                           12000
        Okta_Group                           3400
        Okta_Application                      850
        SAML_AssertionConsumerService         410
        ...
        -----------------------------------------
        Estimated node count:               17512

    Args:
        row_counts: Rows collected per table, as reported by DLT for the run.
    """
    # Several tables can feed one kind (for example application and API service
    # secrets), so rows are summed per kind rather than reported per table.
    # Iterating COUNTED_NODE_KINDS instead of row_counts ignores DLT's own
    # bookkeeping tables, and skipping empty tables keeps kinds without nodes
    # out of the output.
    counts: Counter[str] = Counter()
    for table, kind in COUNTED_NODE_KINDS.items():
        if rows := row_counts.get(table):
            counts[kind] += rows

    # The total shares the table's columns, so its label counts towards the width.
    width: int = max(len(label) for label in (*counts, _TOTAL_LABEL))

    def line(label: str, count: int) -> str:
        """Format one table row with the count right-aligned."""
        return f"{label:<{width}}  {count:>10}"

    # Largest kinds first, since those drive the estimate; ties sort by name
    # so the table is stable between runs.
    for kind, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        print(line(kind, count))

    total: str = line(_TOTAL_LABEL, sum(counts.values()))
    print("-" * len(total))
    print(total)
