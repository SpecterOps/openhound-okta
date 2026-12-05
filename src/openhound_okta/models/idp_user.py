from datetime import datetime

from openhound.core.asset import BaseAsset, EdgeDef
from openhound.core.models.entries_dataclass import Edge, EdgeProperties
from openhound_saml_producer.facts import AccountFact
from openhound_saml_producer.sp import service_provider_edges
from pydantic import BaseModel, ConfigDict, Field

from openhound_okta.graph import OktaOwnedEdgePath
from openhound_okta.kinds import edges as ek, nodes as nk
from openhound_okta.main import app
from openhound_okta.models.saml import (
    INBOUND_PRODUCER,
    inbound_environment_id,
    inbound_provider_fact,
    log_inbound_warnings,
    saml_idp_user_identity_evidence,
    saml_match_source,
    normalize_okta_account_state,
)
from openhound_okta.utils.entra_tenant import EntraTenantIdResolver


class Profile(BaseModel):
    last_name: str | None = Field(alias="lastName", default=None)
    first_name: str | None = Field(alias="firstName", default=None)
    email: str | None = None
    ms_object_identifier: str | None = Field(
        alias="msObjectIdentifier",
        default=None,
    )
    subject_name_id: str | None = Field(alias="subjectNameId", default=None)
    subject_name_qualifier: str | None = Field(
        alias="subjectNameQualifier",
        default=None,
    )
    subject_sp_name_qualifier: str | None = Field(
        alias="subjectSpNameQualifier",
        default=None,
    )


@app.asset(
    description="Okta identity provider asset",
    edges=[
        EdgeDef(
            start=nk.IDP,
            end=nk.USER,
            kind=ek.IDENTITY_PROVIDER_FOR,
            description="Identity provider manages user",
            traversable=True,
        ),
        EdgeDef(
            start=nk.ORG,
            end=nk.USER,
            kind=ek.INBOUND_SSO,
            description="User identity via SSO",
            traversable=True,
        ),
        EdgeDef(
            start=nk.SAML_SERVICE_PROVIDER,
            end=nk.USER,
            kind=ek.SAML_HAS_ACCOUNT,
            description="SAML service provider can map assertions to an Okta user account",
            traversable=False,
        ),
    ],
)
class IDPUser(BaseAsset):
    model_config = ConfigDict(populate_by_name=True)

    id: str
    external_id: str | None = Field(alias="externalId", default=None)
    created: datetime | None = None
    last_updated: datetime | None = Field(alias="lastUpdated", default=None)
    profile: Profile | None = None

    # Additional
    idp_id: str
    idp_type: str
    idp_protocol_type: str | None = None
    idp_name: str
    idp_status: str | None = None
    idp_url: str | None = None
    idp_subject_user_name_template: str | None = None
    idp_subject_match_type: str | None = None
    idp_subject_filter: str | None = None

    @property
    def as_node(self):
        return None

    @property
    def _inbound_sso_edge(self):
        entra_object_id = self.profile.ms_object_identifier if self.profile else None
        if (
            self.idp_type == "SAML2"
            and self.idp_url
            and EntraTenantIdResolver.is_microsoft_login_url(self.idp_url)
            and entra_object_id
        ):
            yield Edge(
                kind=ek.INBOUND_SSO,
                start=OktaOwnedEdgePath(value=entra_object_id, match_by="id"),
                end=OktaOwnedEdgePath(value=self.id, match_by="id"),
                properties=EdgeProperties(traversable=True),
            )

    @property
    def _identity_provider_for_edge(self):
        yield Edge(
            kind=ek.IDENTITY_PROVIDER_FOR,
            start=OktaOwnedEdgePath(value=self.idp_id, match_by="id"),
            end=OktaOwnedEdgePath(value=self.id, match_by="id"),
            properties=EdgeProperties(traversable=True),
        )

    @property
    def _saml_has_account_edge(self):
        if self.idp_type != "SAML2" or self.idp_protocol_type != "SAML2":
            return
        if self.idp_status and self.idp_status != "ACTIVE":
            return

        evidence = saml_idp_user_identity_evidence(self)
        if not evidence["match_values"]:
            return
        lookup = self._lookup
        provider = inbound_provider_fact(
            inbound_environment_id(lookup),
            self.idp_id,
            self.idp_name,
            self.idp_status == "ACTIVE",
        )
        edges, warnings = service_provider_edges(
            INBOUND_PRODUCER,
            provider,
            native=None,
            trusted_issuer=None,
            routes=(),
            accounts=(
                AccountFact(
                    account=OktaOwnedEdgePath(value=self.id, match_by="id"),
                    match_values=evidence["match_values"],
                    email_match_values=evidence["email_match_values"],
                    entra_object_id_match_values=evidence[
                        "entra_object_id_match_values"
                    ],
                    scoped_exact_match_values=evidence["scoped_exact_match_values"],
                    source_field=saml_match_source(self.idp_subject_user_name_template),
                    account_state=normalize_okta_account_state(
                        lookup.user_status(self.id)
                    ),
                    direct_binding=True,
                    direct_binding_source="GET /api/v1/idps/{idpId}/users",
                ),
            ),
        )
        log_inbound_warnings(warnings)
        yield from edges

    @property
    def edges(self):
        yield from self._identity_provider_for_edge
        yield from self._inbound_sso_edge
        yield from self._saml_has_account_edge
