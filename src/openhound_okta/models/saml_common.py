"""What the inbound and the outbound SAML facts share: the producer and its helpers."""

from openhound.core.asset import BaseAsset
from openhound_saml_producer import Producer
from openhound_saml_producer.contract import NodeKind
from openhound_saml_producer.identity import owned_id
from pydantic import PrivateAttr

from openhound_okta.graph import SAML_SOURCE_KIND
from openhound_okta.lookup import OktaLookup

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
