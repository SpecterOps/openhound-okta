"""What the inbound and the outbound SAML facts share: the producer and its helpers."""

import logging
from collections.abc import Callable
from typing import Any

from openhound.core.asset import BaseAsset
from openhound_saml_producer import Producer, RouteFact, log_omitted_fact
from openhound_saml_producer.contract import NodeKind
from openhound_saml_producer.identity import owned_id, shared_acs_id
from pydantic import PrivateAttr

from openhound_okta.graph import SAML_SOURCE_KIND
from openhound_okta.lookup import OktaLookup

logger = logging.getLogger(__name__)

PRODUCER = Producer(
    name="okta",
    extension="openhound-okta",
    prefix="okta_",
    technology="okta",
    source_kind=SAML_SOURCE_KIND,
)

# Codes that the library has no standard value for. The prefix is the one that
# the producer registered for this extension.
ISSUER_OMITTED_INVALID_VALUE = "okta_issuer_omitted_invalid_value"
ROUTE_OMITTED_INVALID_ENDPOINT = "okta_route_omitted_invalid_endpoint"
ROUTE_OMITTED_MISSING_ROW = "okta_route_omitted_missing_row"
# A log reason that is not a mark. The route is written without the property.
ROUTE_PROPERTIES_DIFFER = "route_properties_differ"


def environment_id(lookup: OktaLookup) -> str:
    """Return the ID of the Okta organization node, the environment of every fact."""
    org_id = lookup.org_id()
    if not org_id:
        raise ValueError("Okta organization ID is required for SAML facts")
    return org_id.upper()


def federation_provider_id(environment: str, app_id: str) -> str:
    """Return the ID of the SAML provider that an Okta application implements."""
    return owned_id(PRODUCER.name, environment, NodeKind.FEDERATION_PROVIDER, app_id)


def usable(value: str) -> bool:
    """Tell whether the library accepts a value as part of a node ID.

    SAML Core 2.0, section 1.3.1: a string has one non-whitespace character.
    The library also rejects a line feed, so one bad row cannot stop a run.
    """
    return bool(value.strip()) and "\n" not in value


class SamlAsset(BaseAsset):
    """Base of the SAML assets. Their lookup is the one of this source."""

    # Typed as in role_assignment.py: OpenHound sets it when it converts a row.
    _lookup: OktaLookup = PrivateAttr()


def merge_routes(
    rows: list[tuple[Any, ...]],
    *,
    object_kind: str,
    object_id: str,
    on_invalid: Callable[[str], None],
) -> list[RouteFact]:
    """Return one route for each endpoint of the saved route rows.

    A row is (id, acs_url, sp_entity_id, binding, index, is_default, route_source).
    An endpoint is the ACS URL with the SP entity ID. SAML Metadata 2.0, section
    2.2.3, says that the index permits "the indexing of otherwise identical
    endpoints", so rows of one endpoint are normal. The binding, the index, and
    the default flag say how a request selects the endpoint (SAML Metadata 2.0,
    sections 2.2.2 and 2.4.4; SAML Core 2.0, section 3.4.1). Thus:

    - No route is omitted because its rows state different properties.
    - A property that only some rows state is kept.
    - A property that rows state with different values is left out, and one log
      line names it. The collector does not select a value.

    `on_invalid` gets the ID of each row whose endpoint the library rejects.
    """
    endpoints: dict[str, list[tuple[Any, ...]]] = {}
    for row in rows:
        if usable(row[1]) and usable(row[2]):
            endpoints.setdefault(shared_acs_id(row[1], row[2]), []).append(row)
        else:
            on_invalid(row[0])
    return [
        _merge_endpoint(endpoint_rows, object_kind, object_id)
        for endpoint_rows in endpoints.values()
    ]


def _merge_endpoint(
    rows: list[tuple[Any, ...]], object_kind: str, object_id: str
) -> RouteFact:
    values: dict[str, Any] = {}
    differing = []
    for position, name in enumerate(
        ("binding", "index", "is_default", "route_source"), start=3
    ):
        stated = {row[position] for row in rows if row[position] is not None}
        values[name] = next(iter(stated)) if len(stated) == 1 else None
        if len(stated) > 1:
            differing.append(name)
    if differing:
        log_omitted_fact(
            logger,
            reason=ROUTE_PROPERTIES_DIFFER,
            object_kind=object_kind,
            object_id=object_id,
            detail=f"route {rows[0][0]} leaves out {', '.join(differing)}",
        )
    return RouteFact(acs_url=rows[0][1], sp_entity_id=rows[0][2], **values)
