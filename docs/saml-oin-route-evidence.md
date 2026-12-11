# Okta OIN SAML route normalization

This document defines the public, production boundary for deriving SAML
assertion consumer service (ACS) and service-provider entity values from Okta
Integration Network (OIN) applications.

OIN research and live catalog experimentation are maintained separately from
this extension. They are not packaged with `openhound-okta`, loaded during
collection, or required during normalization.

## Evidence boundary

Complete deployed values from `settings.signOn` are authoritative. An OIN
resolver is considered only when explicit route evidence is absent and the
stable Okta application key selects a reviewed profile. The profile must still
validate every required instance value; an application key or label alone is
never sufficient route evidence.

Unknown integrations, incomplete inputs, conflicting inputs, and unsupported
variants fail closed and emit no synthesized route. Both ACS and entity values
are omitted on every fail-closed path. Generated custom integrations remain
supported only through complete explicit deployed route fields.

## Resolver architecture

Production route knowledge is bundled under `src/openhound_okta/oin_routes`.
It is never fetched or loaded as executable plugins at runtime. This keeps graph
output deterministic and ties every route change to collector review, fixtures,
and release versioning.

The registry supports two implementations behind one typed, multi-route
contract:

- declarative profiles for validated variables, exact route templates, and
  optional conditions on exact `settings.app` values; and
- small code resolvers for exceptional conditional behavior.

The registry rejects duplicate application keys. Resolvers preserve distinct
ACS/entity tuples when their index, binding, or default metadata differs and
remove only exact duplicate tuples.

## Shipped profiles

| Okta application key | Required source evidence | Normalized route |
| --- | --- | --- |
| `amazon_aws` | `settings.app.awsEnvironmentType` is `aws.amazon` or `amazonaws-us-gov`, with the override rules in [AWS Account Federation route](#aws-account-federation-route) | Commercial without override: ACS `https://signin.aws.amazon.com/saml`. Commercial with override: the valid `overrideAcsURL`. GovCloud without override: ACS `https://signin.amazonaws-us-gov.com/saml`. Entity `urn:amazon:webservices` in all three |
| `asana` | Standard catalog integration with all explicit ACS and entity route fields absent from `settings.signOn`; incomplete explicit route data fails closed, while complete explicit route data is authoritative | ACS `https://app.asana.com/-/saml/consume`; entity `https://app.asana.com` |
| `okta_org2org` | `settings.app.acsUrl` and `settings.app.audRestriction` | Exact collected ACS and entity values |
| `jamfsoftwareserver` | Validated `settings.app.domain` | ACS `https://<domain>/saml/SSO`; entity `https://<domain>/saml/metadata` |
| `githubenterprisemanageduser` | Validated `settings.app.enterpriseName` | ACS `https://github.com/enterprises/<enterpriseName>/saml/consume`; entity `https://github.com/enterprises/<enterpriseName>` |
| `githubcloud` | Validated `settings.app.githubOrg` or `settings.app.orgName` | ACS `https://github.com/orgs/<githubOrg-or-orgName>/saml/consume`; entity `https://github.com/orgs/<githubOrg-or-orgName>` |
| `panw_globalprotect` | Complete HTTPS origin in `settings.app.baseURL` | ACS `<baseURL>/SAML20/SP/ACS`; entity `<baseURL>/SAML20/SP` |
| `slack` | Validated workspace or Enterprise Grid value in `settings.app.domain` | ACS `https://<domain>.slack.com/sso/saml`; entity `https://slack.com` |
| `zoomus` | One validated vanity label in `settings.app.subDomain` | ACS `https://<subDomain>.zoom.us/saml/SSO`; entity `https://<subDomain>.zoom.us` |
| `realtime_board` | Both Miro custom fields present and null, or both complete validated Miro URLs | Documented standard route or exact custom route |

Each provider records its evidence references and review date in the registry.
Adding another family requires current authoritative route documentation,
source-shaped fixtures, negative cases, and explicit provenance for every route
component.

### AWS Account Federation route

Okta sends no ACS field and no audience field for the `amazon_aws`
application. The profile `aws_account_federation` gives a route in three cases.
In every other case it gives no route and no diagnostic. The provider then gets
the usual `okta_route_omitted_missing_evidence` fact.

The schema permits two environment types only: `aws.amazon` (commercial) and
`amazonaws-us-gov` (GovCloud). Any other value gets no route.

| Case | Required settings | ACS | SP entity ID | Route source |
| --- | --- | --- | --- | --- |
| Commercial, no override | `awsEnvironmentType` is `aws.amazon`. `overrideAcsURL` is null or blank. | `https://signin.aws.amazon.com/saml` | `urn:amazon:webservices` | `documented_aws_commercial_default_route` |
| Commercial, ACS override | `awsEnvironmentType` is `aws.amazon`. `overrideAcsURL` is a valid URL. | The value of `overrideAcsURL` | `urn:amazon:webservices` | `settings.app+observed_okta_trace_aws_route` |
| GovCloud, no override | `awsEnvironmentType` is `amazonaws-us-gov`. `overrideAcsURL` is null or blank. | `https://signin.amazonaws-us-gov.com/saml` | `urn:amazon:webservices` | `observed_okta_trace_aws_govcloud_route` |

A valid `overrideAcsURL` is an HTTPS URL with a host name. It has no user name,
no whitespace, no query, and no fragment. The collector uses the same check as
the Miro custom ACS URL. A set value that is not valid gives no route. The
collector logs one line with the detail `missing_or_malformed_settings.app.overrideAcsURL`.
Conversion continues.

No route and no diagnostic in these cases:

- GovCloud with any `overrideAcsURL` value. No lab trace covers this case.
- A missing `awsEnvironmentType`, or a value other than the two permitted types.
- A missing `overrideAcsURL`. An omitted field does not prove that no override
  exists.

The evidence for each route:

- **Commercial, no override.** The Okta SAML document
  [How to Configure SAML 2.0 for Amazon Web Service](https://saml-doc.okta.com/SAML_Docs/How-to-Configure-SAML-2.0-for-Amazon-Web-Service.html)
  shows the trust policy condition `"SAML:aud": "https://signin.aws.amazon.com/saml"`.
  The page gives no ACS value and no separate audience value. No document gives
  the audience `urn:amazon:webservices`. Sign-ins on a test range showed it
  (`SpecterOps/GlobalTechRange#1663`, 2026-12-06). The lab case
  `amazon-aws-default` of `SpecterOps/GlobalTechRange#1914` showed it again.
  The AWS IAM page
  [Configure SAML assertions for the authentication response](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html),
  read 2026-12-11, says: "The Recipient attribute must include a value that
  matches the AWS sign-in endpoint URL." It also says: "For the AWS value, you
  can also use the global sign-in endpoint `https://signin.aws.amazon.com/saml`."
  The page states no commercial Audience value. It says that the `saml:aud`
  context key "comes from the SAML *recipient* attribute".
- **Commercial, ACS override.** The lab case `amazon-aws-acs-override` of
  `SpecterOps/GlobalTechRange#1914` shows that Okta sent the override URL as
  both Destination and Recipient. The audience did not change. The Okta page
  [Configure the Amazon Web Services Account Federation app in Okta](https://help.okta.com/en-us/content/topics/deploymentguides/aws/aws-configure-aws-app.htm)
  says: "If your type isn't listed, you can set your desired ACS URL in the ACS
  URL field." It also says: "If your environment type is listed, you don't need
  to enter your ACS URL."
- **GovCloud, no override.** The ACS is documented by AWS. The
  [AWS GovCloud (US) User Guide, Identity and Access Management](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/govcloud-iam.html),
  section "How IAM differs", read 2026-12-11, says: "When configuring SAML
  Applications for single sign on in AWS GovCloud (US), the SAML Audience and
  ACS links will be different than those used in the standard Regions." It
  gives "Application ACS URL: `https://signin.amazonaws-us-gov.com/saml`" and
  "Application SAML audience: `urn:amazon:webservices:govcloud`".
  The audience is observed, not documented. The lab case `amazon-aws-us-gov` of
  `SpecterOps/GlobalTechRange#1914` shows that Okta sent
  `https://signin.amazonaws-us-gov.com/saml` as both Destination and Recipient,
  and `urn:amazon:webservices` as the audience. This shows what Okta sends. No
  sign-in to an AWS GovCloud account was made, so no test shows which audience
  AWS GovCloud accepts.
  Consequence: AWS documents a different audience from the one that Okta sends.
  A service provider node that an AWS collector writes with
  `urn:amazon:webservices:govcloud` does not match this route's SP entity ID
  `urn:amazon:webservices`.

The lab cases ran on Okta Preview2, lab revision `2b4d115`, on 2026-12-11. The
cases `amazon-aws-group-mapping` and `amazon-aws-join-all-roles` sent the
commercial values. Their role options do not change the route.

The graph marks the evidence on the `SAML_IssuesAssertionsTo` edge. Its
`route_source` property shows the route source in the table above. The GovCloud
value starts with `observed_okta_trace`, so a reader can see that the route is
not documented. The graph has no separate caveat field.

This change does not change `RoleSessionName` handling. The collector still writes
that value as incomplete (`role_session_name_source_unproven`). Part B of
`SpecterOps/saml-og-research#88` owns it. The lab traces show that
`RoleSessionName` and NameID equal the `credentials.userName` of the application
assignment for the lab user. This change does not use that result.

Gaps:

- No lab trace or document covers GovCloud with an override. The collector gives
  no route for it.
- No lab trace or document covers any other environment type. The schema permits none.
- No sign-in proves which GovCloud audience AWS accepts: the one that Okta sends
  (`urn:amazon:webservices`) or the one that AWS documents
  (`urn:amazon:webservices:govcloud`).

### Asana default promotion

The standard `asana` catalog integration exposes no application setting needed
to select an account, region, or IdP-specific route. A reviewed OIN assertion
used ACS and recipient `https://app.asana.com/-/saml/consume` with audience
`https://app.asana.com`.

Current [Asana authentication documentation](https://help.asana.com/s/article/authentication-and-access-management-options-for-paid-plans?language=en_US)
publishes the same ACS and an SP metadata entity ID with a trailing slash. The
resolver preserves the exact OIN assertion audience without the trailing slash.
Okta's current [Asana setup guide](https://saml-doc.okta.com/SAML_Docs/How-to-Configure-SAML-2.0-for-Asana.html)
corroborates the supported Okta-to-Asana flow. Complete explicit deployed route
fields remain authoritative; incomplete explicit route fields suppress default
promotion.

### Miro default promotion

The `realtime_board` catalog schema exposes optional `customAcsUrl` and
`customEntityId` fields. The resolver selects the documented standard route
only when both keys are present and explicitly null. Omitted fields do not prove
that the catalog default was selected.

Current [Miro SSO documentation](https://help.miro.com/hc/en-us/articles/360017571414-Single-sign-on-SSO)
and [Miro's Okta setup guide](https://help.miro.com/hc/en-us/articles/360023901054-How-to-configure-OKTA-SSO)
document standard ACS `https://miro.com/sso/saml` and entity
`https://miro.com/`, along with customized and data-residency variants.
Complete custom values are preserved only when both are clean HTTPS Miro URLs;
partial, malformed, or non-Miro values fail closed.

## Application-setting graph contract

Equivalent Okta spellings are normalized to canonical graph property names.
Direct ACS/entity/audience fields are separately allowlisted from resolver
selectors, and every resolver declares the raw `settings.app` fields it reads.
A contract test requires each dependency to be graph-expressed or explicitly
documented as collection-time-only.

`Okta_Application.saml_route_setting_fields` contains only canonical names of
safe allowlisted route fields present in the source object. A field name remains
present when its source value is null, while the value property is omitted. This
supports default-versus-unknown analysis without exposing arbitrary setting
names or credential-like values.

## Resolver contract

A resolver must:

1. select only by a stable Okta application key;
2. validate every required instance value before constructing a route;
3. preserve exact route values and source-field provenance;
4. retain multiple authoritative routes and their endpoint metadata;
5. defer to complete explicit `settings.signOn` evidence;
6. report conflicts and incomplete evidence diagnostically; and
7. emit neither ACS nor entity values for unknown, malformed, partial, or
   unsupported variants.

For example, the GlobalProtect resolver accepts only a complete HTTPS origin in
`settings.app.baseURL`. It rejects credentials, whitespace, expressions,
non-HTTPS schemes, paths, query strings, fragments, and malformed hosts or
ports. It preserves the supplied authority, including an explicit port, and
appends only the documented GlobalProtect SP paths.
