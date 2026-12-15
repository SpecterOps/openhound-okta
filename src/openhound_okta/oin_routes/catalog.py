from openhound_okta.app_names import AppName

from .contract import NameIdFormatDefault
from .declarative import RouteCondition, RouteProfile, RouteTemplate, RouteVariable
from .validators import (
    github_slug,
    host_label,
    host_scope,
    https_origin,
    https_url,
    present_string,
    slack_domain,
)


OIN_ROUTE_PROFILES = (
    RouteProfile(
        profile_id="asana",
        app_keys=(AppName.ASANA,),
        variables=(),
        routes=(
            RouteTemplate(
                acs="https://app.asana.com/-/saml/consume",
                sp_entity="https://app.asana.com",
                acs_variables=(),
                sp_entity_variables=(),
                acs_static_source="documented_static_asana_acs",
                sp_entity_static_source="observed_static_asana_audience",
            ),
        ),
        target_product_family="asana",
        route_source="documented_asana_default_route",
        extraction_mode="allowlisted_static_default_route",
        evidence_references=(
            "https://help.asana.com/s/article/authentication-and-access-management-options-for-paid-plans?language=en_US",
            "https://saml-doc.okta.com/SAML_Docs/How-to-Configure-SAML-2.0-for-Asana.html",
            "docs/saml-oin-route-evidence.md#asana-default-promotion",
        ),
        evidence_reviewed_at="2026-08-15",
    ),
    RouteProfile(
        profile_id="aws_account_federation",
        app_keys=(AppName.AWS_ACCOUNT_FEDERATION,),
        # Okta returns no ACS or audience for this application. Each route
        # below has its own environment condition, so a variant that is not
        # listed gets no route.
        variables=(
            RouteVariable(
                name="override_acs_url",
                app_field="overrideAcsURL",
                # Same validator as the Miro custom ACS: one clean HTTPS URL.
                validator=https_url,
                diagnostic="missing_or_malformed_settings.app.overrideAcsURL",
            ),
        ),
        routes=(
            RouteTemplate(
                acs="https://signin.aws.amazon.com/saml",
                sp_entity="urn:amazon:webservices",
                acs_variables=(),
                sp_entity_variables=(),
                acs_static_source="documented_static_aws_commercial_acs",
                sp_entity_static_source="observed_static_aws_commercial_audience",
                conditions=(
                    RouteCondition(app_field="awsEnvironmentType", equals="aws.amazon"),
                    RouteCondition(app_field="overrideAcsURL", equals=None),
                ),
            ),
            RouteTemplate(
                acs="{override_acs_url}",
                sp_entity="urn:amazon:webservices",
                acs_variables=("override_acs_url",),
                sp_entity_variables=(),
                sp_entity_static_source="observed_static_aws_audience",
                # The ACS value is the application setting. Okta sent it as
                # Destination and Recipient, and the audience was observed.
                route_source="settings.app+observed_okta_trace_aws_route",
                extraction_mode="allowlisted_deterministic_route",
                conditions=(
                    RouteCondition(app_field="awsEnvironmentType", equals="aws.amazon"),
                    RouteCondition(app_field="overrideAcsURL", not_blank=True),
                ),
            ),
            RouteTemplate(
                acs="https://signin.amazonaws-us-gov.com/saml",
                sp_entity="urn:amazon:webservices",
                acs_variables=(),
                sp_entity_variables=(),
                # The ACS is documented by AWS for GovCloud. The audience is what
                # Okta sent in a lab trace. AWS documents a different GovCloud
                # audience (urn:amazon:webservices:govcloud), and no sign-in shows
                # which audience AWS accepts. The route_source marks this evidence.
                acs_static_source="documented_static_aws_govcloud_acs",
                sp_entity_static_source="observed_static_aws_govcloud_audience",
                route_source="observed_okta_trace_aws_govcloud_route",
                conditions=(
                    RouteCondition(
                        app_field="awsEnvironmentType",
                        equals="amazonaws-us-gov",
                    ),
                    RouteCondition(app_field="overrideAcsURL", equals=None),
                ),
            ),
        ),
        target_product_family="aws",
        route_source="documented_aws_commercial_default_route",
        extraction_mode="allowlisted_static_default_route",
        # ACS: AWS sign-in endpoint (AWS IAM SAML page) and Okta's trust policy
        # example. GovCloud ACS: AWS GovCloud IAM page. Audience: observed in the
        # sign-ins of GlobalTechRange#1663 on 2026-12-06 and in the Okta lab
        # cases of GlobalTechRange#1914 on 2026-12-11; no commercial document
        # gives it, and AWS documents only the GovCloud audience below.
        evidence_references=(
            "https://help.okta.com/en-us/content/topics/deploymentguides/aws/aws-configure-aws-app.htm",
            "https://saml-doc.okta.com/SAML_Docs/How-to-Configure-SAML-2.0-for-Amazon-Web-Service.html",
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html",
            "https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/govcloud-iam.html",
            "docs/saml-oin-route-evidence.md#aws-account-federation-route",
        ),
        evidence_reviewed_at="2026-12-11",
    ),
    RouteProfile(
        profile_id="okta_org2org",
        app_keys=(AppName.OKTA_ORG2ORG,),
        variables=(
            RouteVariable(
                name="acs_url",
                app_field="acsUrl",
                validator=present_string,
                diagnostic="missing_settings.app.acsUrl",
            ),
            RouteVariable(
                name="sp_entity_id",
                app_field="audRestriction",
                validator=present_string,
                diagnostic="missing_settings.app.audRestriction",
            ),
        ),
        routes=(
            RouteTemplate(
                acs="{acs_url}",
                sp_entity="{sp_entity_id}",
                acs_variables=("acs_url",),
                sp_entity_variables=("sp_entity_id",),
            ),
        ),
        target_product_family="okta_org2org",
        route_source="settings.app",
        extraction_mode="oin_explicit_fields",
        evidence_references=("openhound_saml:os-0bef",),
        evidence_reviewed_at="2026-07-13",
    ),
    RouteProfile(
        profile_id="jamf_pro",
        app_keys=(AppName.JAMF_SAML,),
        variables=(
            RouteVariable(
                name="domain",
                app_field="domain",
                validator=host_scope,
                diagnostic="missing_or_malformed_settings.app.domain",
            ),
        ),
        routes=(
            RouteTemplate(
                acs="https://{domain}/saml/SSO",
                sp_entity="https://{domain}/saml/metadata",
                acs_variables=("domain",),
                sp_entity_variables=("domain",),
            ),
        ),
        target_product_family="jamf_pro",
        route_source="settings.app+documented_jamf_route",
        extraction_mode="allowlisted_deterministic_route",
        evidence_references=("openhound_saml:os-0bef",),
        evidence_reviewed_at="2026-07-13",
    ),
    RouteProfile(
        profile_id="github_enterprise",
        app_keys=(AppName.GITHUB_ENTERPRISE_MANAGED_USER,),
        variables=(
            RouteVariable(
                name="enterprise_name",
                app_field="enterpriseName",
                validator=github_slug,
                diagnostic=("missing_or_malformed_settings.app.enterpriseName"),
            ),
        ),
        routes=(
            RouteTemplate(
                acs="https://github.com/enterprises/{enterprise_name}/saml/consume",
                sp_entity="https://github.com/enterprises/{enterprise_name}",
                acs_variables=("enterprise_name",),
                sp_entity_variables=("enterprise_name",),
            ),
        ),
        target_product_family="github_enterprise",
        route_source="settings.app+documented_github_route",
        extraction_mode="allowlisted_deterministic_route",
        evidence_references=("openhound_saml:os-0bef",),
        evidence_reviewed_at="2026-07-13",
    ),
    RouteProfile(
        profile_id="palo_alto_globalprotect",
        app_keys=(AppName.PALO_ALTO_GLOBALPROTECT,),
        variables=(
            RouteVariable(
                name="base_url",
                app_field="baseURL",
                validator=https_origin,
                diagnostic="missing_or_malformed_settings.app.baseURL",
            ),
        ),
        routes=(
            RouteTemplate(
                acs="{base_url}/SAML20/SP/ACS",
                sp_entity="{base_url}/SAML20/SP",
                acs_variables=("base_url",),
                sp_entity_variables=("base_url",),
            ),
        ),
        target_product_family="palo_alto_globalprotect",
        route_source="settings.app+documented_globalprotect_route",
        extraction_mode="allowlisted_deterministic_route",
        evidence_references=(
            "https://saml-doc.okta.com/SAML_Docs/How-to-Configure-SAML-2.0-for-Palo-Alto-Networks-GlobalProtect.html",
            "https://docs.paloaltonetworks.com/prisma-access/administration/prisma-access-advanced-deployments/mobile-user-globalprotect-advanced-deployments/configure-multiple-portals-in-prisma-access",
        ),
        evidence_reviewed_at="2026-08-13",
    ),
    RouteProfile(
        profile_id="slack",
        app_keys=(AppName.SLACK,),
        variables=(
            RouteVariable(
                name="domain",
                app_field="domain",
                validator=slack_domain,
                diagnostic="missing_or_malformed_settings.app.domain",
            ),
        ),
        routes=(
            RouteTemplate(
                acs="https://{domain}.slack.com/sso/saml",
                sp_entity="https://slack.com",
                acs_variables=("domain",),
                sp_entity_variables=(),
                sp_entity_static_source="documented_static_slack_sp_entity",
            ),
        ),
        target_product_family="slack",
        route_source="settings.app+documented_slack_route",
        extraction_mode="allowlisted_deterministic_route",
        evidence_references=(
            "https://developer.okta.com/docs/api/openapi/okta-management/management/tags/application/",
            "https://help.okta.com/en-us/content/topics/provisioning/slack/slck-integrate-slack.htm",
            "https://slack.com/help/articles/205168057-Custom-SAML-single-sign-on",
        ),
        evidence_reviewed_at="2026-08-13",
    ),
    RouteProfile(
        profile_id="zoom_single_vanity",
        app_keys=(AppName.ZOOM,),
        variables=(
            RouteVariable(
                name="subdomain",
                app_field="subDomain",
                validator=host_label,
                diagnostic="missing_or_malformed_settings.app.subDomain",
            ),
        ),
        routes=(
            RouteTemplate(
                acs="https://{subdomain}.zoom.us/saml/SSO",
                sp_entity="https://{subdomain}.zoom.us",
                acs_variables=("subdomain",),
                sp_entity_variables=("subdomain",),
            ),
        ),
        target_product_family="zoom",
        route_source="settings.app+documented_zoom_single_vanity_route",
        extraction_mode="allowlisted_deterministic_route",
        evidence_references=(
            "https://developer.okta.com/docs/api/openapi/okta-management/management/tags/application/",
            "https://support.zoom.com/hc/en/article?id=zm_kb&sysparm_article=KB0063256",
        ),
        evidence_reviewed_at="2026-08-13",
    ),
)


_GTR_2040 = (
    "https://github.com/SpecterOps/GlobalTechRange/issues/2040#issuecomment-7722846605"
)
_NAME_ID_EVIDENCE_PAGE = "docs/saml-oin-route-evidence.md#nameid-format-defaults"

# The NameID Format that Okta sends when `subjectNameIdFormat` is empty. The Okta
# API returns no such format, so only an observed sign-in gives it. An
# application type with no entry has a format that is not known. Each entry
# lists its evidence, and the evidence page lists the tenants and the gaps.
OIN_NAME_ID_FORMAT_DEFAULTS = (
    NameIdFormatDefault(
        app_key=AppName.AWS_ACCOUNT_FEDERATION,
        name_id_format="urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified",
        evidence_references=(
            "https://github.com/SpecterOps/GlobalTechRange/issues/1914",
            "https://github.com/SpecterOps/GlobalTechRange/issues/1947",
            _GTR_2040,
            _NAME_ID_EVIDENCE_PAGE,
        ),
        evidence_reviewed_at="2026-12-15",
    ),
    NameIdFormatDefault(
        app_key=AppName.PALO_ALTO_GLOBALPROTECT,
        name_id_format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        evidence_references=(
            "https://github.com/SpecterOps/GlobalTechRange/issues/1948",
            _GTR_2040,
            _NAME_ID_EVIDENCE_PAGE,
        ),
        evidence_reviewed_at="2026-12-15",
    ),
    NameIdFormatDefault(
        app_key=AppName.MIRO,
        name_id_format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        evidence_references=(
            "https://github.com/SpecterOps/GlobalTechRange/issues/1948",
            _GTR_2040,
            _NAME_ID_EVIDENCE_PAGE,
        ),
        evidence_reviewed_at="2026-12-15",
    ),
    NameIdFormatDefault(
        app_key=AppName.SALESFORCE,
        name_id_format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        evidence_references=(_GTR_2040, _NAME_ID_EVIDENCE_PAGE),
        evidence_reviewed_at="2026-12-15",
    ),
    NameIdFormatDefault(
        app_key=AppName.SLACK,
        name_id_format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        evidence_references=(_GTR_2040, _NAME_ID_EVIDENCE_PAGE),
        evidence_reviewed_at="2026-12-15",
    ),
    NameIdFormatDefault(
        app_key=AppName.WORKDAY,
        name_id_format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        evidence_references=(_GTR_2040, _NAME_ID_EVIDENCE_PAGE),
        evidence_reviewed_at="2026-12-15",
    ),
    NameIdFormatDefault(
        app_key=AppName.ZOOM,
        name_id_format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        evidence_references=(_GTR_2040, _NAME_ID_EVIDENCE_PAGE),
        evidence_reviewed_at="2026-12-15",
    ),
)
