<p align="center">
  <a href="https://specterops.io" target="_blank">
    <img alt="A project powered by SpecterOps - Creators of BloodHound" src="https://raw.githubusercontent.com/SpecterOps/OpenHound/refs/heads/main/.github/GitHub-Header.png" width="100%" style="max-width: 100%;">
  </a>
</p>

<h4 align="center">
  Okta collector for OpenHound
</h4>

<!-- Standard shields, please do not remove -->
<p align="center">
  <a href="https://slack.specterops.io"><img src="https://custom-icon-badges.demolab.com/badge/Slack-BloodHound%20Gang-4A154B?logo=slack&logoColor=fff" alt="Slack"/></a>
  <a href="https://reddit.com/r/SpecterOpsCommunity"><img src="https://img.shields.io/badge/Reddit-r/SpecterOpsCommunity-FF4500?logo=reddit&logoColor=white" alt="SpecterOps on Reddit"/></a>
  <a href="https://github.com/specterops"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fspecterops%2F.github%2Fmain%2Fconfig%2Fshield.json&style=flat" alt="Sponsored by SpecterOps"/></a>
</p>


<p align="center">
  <a href="https://x.com/SpecterOps"><img src="https://img.shields.io/twitter/follow/SpecterOps?style=social" alt="@SpecterOps on Twitter"/></a>
  <a href="https://www.linkedin.com/company/specterops/"><img src="https://custom-icon-badges.demolab.com/badge/LinkedIn-0A66C2?logo=linkedin-white&logoColor=fff" alt="Connect on LinkedIn"/></a>
  <a href="https://infosec.exchange/@specterops"><img src="https://img.shields.io/mastodon/follow/109314317500800201?domain=https%3A%2F%2Finfosec.exchange&style=social" alt="Connect on Mastodon"/></a>
</p>

---

## About

OpenHound is a standardized framework for building and running OpenGraph collectors and converters. It is built in
Python and powered by the [Data Load Tool (DLT)](https://dlthub.com/docs/intro) library, giving you a consistent
workflow to collect, process, and convert data from any source into BloodHound-compatible graphs.

The openhound-okta extension collects Okta resources and transforms these into usable nodes and edges for
BloodHound.

For SAML catalog integrations, see the [OIN route evidence and resolver
contract](docs/saml-oin-route-evidence.md). The collector prefers explicit
deployed routes and otherwise fails closed unless a reviewed catalog resolver
has the complete settings it requires.

## Inbound SAML nodes and edges

The `SAML_*` nodes and edges of an inbound identity provider (Okta as the
service provider) come from `openhound-saml-producer`. The library gives each
ID. The service provider node ID comes from the identity provider ID and the
Okta organization. The issuer ID comes from the entity ID, and the ACS route ID
comes from the ACS URL and the service provider entity ID. Surrounding
white space is not part of an issuer or route string. Different Okta tenants
that see the same issuer or route therefore write the same shared node.

When the collector cannot prove a fact, it leaves the fact out. The
`SAML_ServiceProvider` node then lists a reason code in `omitted_facts`, and the
log has one `saml fact problem` line with the identity provider ID. An account
edge whose provider link rows disagree has `incomplete_reason`
`conflicting_account_records` and no direct link. Login rows that disagree put
that reason on the login value edge. The account edge then keeps the direct
link that an agreeing provider link proves, and has the reason only when it has
no match value. No such case stops the
conversion. The reason codes that start with `okta_` are
`okta_rule_omitted_unsupported_policy`, `okta_issuer_omitted_invalid_value`,
`okta_route_omitted_invalid_endpoint`, `okta_route_omitted_missing_row`,
`okta_rule_omitted_missing_row`, `okta_rule_omitted_conflicting_rows` and
`okta_provider_evidence_repeated_rows`.
The last code is for an identity provider that the collection saved twice with
different values. The collector then writes the service provider node with its
identity only and this code, and writes no edge for it. Identical repeated rows
write the same node and edges more than once. The collector does not handle
this case, and a real collection does not give it.

The library IDs differ from the IDs of earlier collector versions. An upload
does not remove the earlier nodes. They age out under the normal retention of
the instance. Operators may purge the instance when a clean graph is needed.

## SAML attribute values from group expressions

A SAML attribute statement can list expressions that each test one group and
give one or more fixed values. Okta can use these expressions to supply the
AWS `Role` attribute.
The producer writes the values of each user as one `SAML_HasClaimValue` edge
on the claim mapping. The values are the union of the tests that pass for
that user.

Use one of these forms for all the group tests in the statement. Use
double-quoted literals with no quote or backslash in the text.

```text
isMemberOfGroupName("<group name>") ? "<value>" : null
isMemberOfGroup("<group ID>") ? {"<value>"} : {}
isMemberOfGroupName("<group name>") ? {"<first value>", "<second value>"} : {}
```

These are the single-group functions in the [Okta Expression Language group
functions](https://developer.okta.com/docs/reference/okta-expression-language/#group-functions).

Okta shows the array literal `{"This", "is", " a ", "test"}` and calls
`{}` an “empty list.” The AWS guide confirms that SAML can carry multiple
roles. Sources checked 2026-12-04. [Okta array syntax](https://developer.okta.com/docs/reference/okta-expression-language/#array-functions),
[Okta empty lists](https://developer.okta.com/docs/reference/okta-expression-language/#constants-and-operators),
and [Okta AWS integration guide](https://help.okta.com/en-us/Content/Topics/DeploymentGuides/AWS/aws-about-integration.htm).

The range uses the list form so a nonmember's test returns no values. The
range source records that this Okta app writes an empty `AttributeValue`
when a test returns `null`. [Range commit be8a7dd5](https://github.com/SpecterOps/GlobalTechRange/commit/be8a7dd5)
and [sign-in evidence in #1056](https://github.com/SpecterOps/GlobalTechRange/issues/1056).

An expression that is only one double-quoted literal, such as `"<value>"`,
gives every eligible user that value. The value is the exact text between the
quotes. The text must not be empty and must not contain a quote or backslash.
This form has no group test, so `incomplete` is `false` for each eligible user.

The result for each user depends on the group tests:

| State | `match_values` | `incomplete` |
| --- | --- | --- |
| Every test passes | The values of all tests | `false` |
| One or more tests fail in the string form for the AWS `Role` attribute in a custom app | The values of the tests that pass, if any | `true` |
| One or more tests fail in the list form or for another attribute | The values of the tests that pass, if any | `false` |
| The result is unknown | Empty | `true` |

For the exact attribute name `https://aws.amazon.com/SAML/Attributes/Role`,
a failed string test gives the reason `okta_null_clause_gives_empty_value`.
The AWS Console and AWS STS refused a response that had both an empty
`Role` value and a valid pair. The collector keeps the passing values as
raw evidence and leaves `canonical_match_values` empty. The correlator
has no proven `Role` value from which it can give an AWS role path.
A different service provider can also refuse an empty value. The collector
has evidence for AWS `Role` only. [Sign-in results in #1572](https://github.com/SpecterOps/GlobalTechRange/issues/1572#issuecomment-7414148677).

The result is unknown, and no value is written, for every other form: a chain
where the first match wins, `isMemberOfAnyGroup` with several IDs, the name
prefix, contains, and regular expression functions, `&&` and `||`, a constant
joined to a field or function, and any other text. It is also unknown when a
name test matches two groups or differs from the group name only in letter
case, because Okta does not document the case rule. One unknown test makes the whole result unknown, even when another
test passes. A test of a group that no collected group matches is false.

Membership is proven for a group only when the number of collected members
equals the member count (`_embedded.stats.usersCount`) that Okta reports for the
group. When the counts differ or either is missing, the test is unknown.

The `namespace` of the Okta attribute statement is kept as the NameFormat of the
claim mapping.

## SAML Role values of the AWS Account Federation application

The Okta application "AWS Account Federation" (`name` = `amazon_aws`, sign-on
mode SAML 2.0) gives the `Role` attribute from its own settings, not from an
attribute statement. The producer adds a claim mapping for `Role` and one for
`RoleSessionName` to this application. It then writes one `SAML_HasClaimValue`
edge for each user and mapping. The sources of each rule are in the SAML
contract guide, section 11, "Okta: the settings of the AWS Account Federation
application" (`docs/openhound-saml-contract-guide.md` in `saml-og-research`).
The work item is `SpecterOps/saml-og-research#88`.

- **Roles on an assignment.** The roles are `samlRoles` in the profile of the
  application user, or `role` if the list is empty. With `joinAllRoles`, the
  `samlRoles` of each group assignment of the user are added. A value is one
  provider ARN and one role ARN, joined by a comma. The provider is
  `identityProviderArn`. The role ARN has the partition and account of
  `identityProviderArn` and the role name.
- **Group mapping** (`useGroupMapping`). The App Filter selects the groups
  that Okta can test: `okta` selects Okta groups, and an application name
  selects the groups of that application. The `preproc` step runs the Group
  Filter in DuckDB (RE2), one time for each application, and writes the groups
  that give a value and the groups of each user to the table
  `aws_role_sources`. The Group Filter must use only ASCII syntax with the same
  meaning in Java and RE2: literals, character classes, `\w`, `\d`, `\s`,
  `\S`, the quantifiers `?`, `*`, `+` and `{n,m}`, groups, alternatives, and the
  anchors `^` and `$`. It must have the groups `(?{{role}}` and
  `(?{{accountid}}` one time each. Each group name is tested four ways: the
  full name or a part of it, with and without letter case. The Role Value
  Pattern must give one provider ARN and one role ARN.
- **`RoleSessionName`.** The value is always empty and incomplete. A custom
  `RoleSessionName` statement on this application is kept and is also
  incomplete.

A custom attribute statement for `Role` on this application is also read, as
for other applications. Its value gets the roles from the settings added and is
incomplete.

Okta does not document seven items (the record, "Not documented"). Each value
that depends on one of them has `incomplete` set to `true` and one
`incomplete_reason`. At this time every role from an assignment depends on item
1, so each such value is incomplete. When more than one reason applies, the
first in this table is written.

| `incomplete_reason` | The value is incomplete because |
| --- | --- |
| `role_source_conflict` | The application also has a custom `Role` attribute statement (Issue rule 1). |
| `role_source_precedence_unproven` | The user has values from assignment roles and from group mapping. Okta does not document which wins (item 2). |
| `app_filter_empty_unproven` | The App Filter is empty. Okta does not document what this means (item 5). |
| `app_filter_unmapped` | The App Filter names no collected application, or a group that can match has no known source: a built-in group, or an application group whose source application is not collected (Issue rule 3, step 1). |
| `group_filter_unsupported` | The Group Filter is missing, has syntax outside the shared set (a character that is not ASCII is outside it), does not have exactly the two named groups, repeats a group that holds a quantifier or an alternative (such as `(\w+)+`), or DuckDB does not accept it. It also breaks a size limit: at most 512 characters, group nesting at most 8, repeat counts at most 3 digits, and no `-` that makes a range with `\w`, `\d`, `\s` or `\S` in a class (Issue rule 3, step 2). |
| `group_filter_match_unproven` | A group name matches in some of the four ways and not in others, or a match leaves `role` or `accountid` empty or unset. Okta does not document the match rule (item 3). It also applies when DuckDB and Java can differ for the name: the name has U+212A or U+017F (RE2 folds them with `k` and `s`), or it ends in a line end and the filter has `$`. |
| `role_value_pattern_unsupported` | The Role Value Pattern lacks `${accountid}` or `${role}`, or its result is not one provider ARN and one role ARN (Issue rule 3, step 4). |
| `group_mapping_scope_unproven` | A group that gives a value has no assignment to this application. Okta does not say if it tests all groups of the user or only assigned groups (item 4). The value is complete only for assigned groups. |
| `group_membership_incomplete` | The collected members of a group that decides the value are not complete, or the group data is not available (Issue rule 2, step 5). |
| `group_role_default_unproven` | Under Join all roles, a group of the user has a `role` and no `samlRoles`. Okta does not document its default role (Issue rule 2, step 3; not one of the seven items). |
| `identity_provider_arn_unusable` | `identityProviderArn` is missing or is not a SAML provider ARN without a comma in its name (Issue rule 2, step 5). |
| `role_name_not_plain` | A role name, on a user or a group, is not text or not a plain IAM role name, for example a name from the old setting Connected Accounts IDs (item 7). |
| `role_pair_rule_unproven` | The value has a pair made from a role name on an assignment (item 1). |
| `role_session_name_source_unproven` | The source of the `RoleSessionName` value is not documented (item 6). |

[![Python Version](https://img.shields.io/badge/Python-3.13-brightgreen.svg)](#about)

## Getting Started

Follow the OpenHound docs to get started:

- [OpenHound Documentation](https://bloodhound.specterops.io/openhound/overview)

## Docker Compose

Run the BHE scheduler using the [Docker Compose deployment guide](docker-compose/README.md).
Release images are published to `ghcr.io/specterops/openhound-okta` for Linux AMD64 and ARM64,
with scheduler tags `<version>` and `latest`, and CLI tags `<version>-cli` and `latest-cli`.

## Authentication

The collector supports three Okta authentication methods. Configure exactly one of them in `.dlt/secrets.toml` or
through the equivalent environment variables.

### Private key (JWT) authentication

An OAuth 2.0 service app whose client authentication is set to public key / private key.
The private key is a JWK in JSON form, supplied either as a file path or base64-encoded:

```toml
[sources.source.okta.credentials]
base_url = "https://<tenant>.okta.com"
client_id = "<client-id>"
private_key_path = "<path-to-jwk.json>"
# Or, instead of private_key_path:
# private_key_b64 = "<base64-encoded-jwk-json>"
```

For environment-only deployments, use the equivalent variables:

```text
SOURCES__SOURCE__OKTA__CREDENTIALS__BASE_URL=https://<tenant>.okta.com
SOURCES__SOURCE__OKTA__CREDENTIALS__CLIENT_ID=<client-id>
SOURCES__SOURCE__OKTA__CREDENTIALS__PRIVATE_KEY_PATH=<path-to-jwk.json>
# Or, instead of PRIVATE_KEY_PATH:
# SOURCES__SOURCE__OKTA__CREDENTIALS__PRIVATE_KEY_B64=<base64-encoded-jwk-json>
```

### Client secret authentication

An Okta Integration Network (OIN) API Service Integration, using the client ID and client secret Okta issues when it
is installed in the org:

```toml
[sources.source.okta.credentials]
base_url = "https://<tenant>.okta.com"
client_id = "<client-id>"
client_secret = "<client-secret>"
```

For environment-only deployments, use the equivalent variables:

```text
SOURCES__SOURCE__OKTA__CREDENTIALS__BASE_URL=https://<tenant>.okta.com
SOURCES__SOURCE__OKTA__CREDENTIALS__CLIENT_ID=<client-id>
SOURCES__SOURCE__OKTA__CREDENTIALS__CLIENT_SECRET=<client-secret>
```

### API token (SSWS) authentication

A classic API token, also called an SSWS token. Such tokens are user-specific and act with the permissions of the
administrator they were issued to:

```toml
[sources.source.okta.credentials]
base_url = "https://<tenant>.okta.com"
token = "<api-token>"
```

For environment-only deployments, use the equivalent variables:

```text
SOURCES__SOURCE__OKTA__CREDENTIALS__BASE_URL=https://<tenant>.okta.com
SOURCES__SOURCE__OKTA__CREDENTIALS__TOKEN=<api-token>
```

### Bearer token lifecycle

With private key or client secret authentication, the collector uses the respective secret to fetch an OAuth 2.0
bearer token and refreshes that token before it expires, so long-running collections continue across the Okta access
token lifetime. If a refresh fails while the current token is
still valid, the collector keeps using that token and retries the refresh after a short cooldown. If Okta rejects a
bearer token, the collector retries the request with a fresh token, unless the response shows the
failure is unrelated to the token.

## Rate-limit behavior

The collector coordinates requests by Okta API endpoint family. Families are aligned one-to-one with the Okta
rate-limit buckets observed for the collector's endpoints (per-user reads, the users listing, groups, apps, IAM,
devices, OAuth clients, API service integrations, and the `/api/v1` catch-all); the per-minute limits of those
buckets differ by org tier. It limits concurrent requests, observes
`X-Rate-Limit-Remaining` and `X-Rate-Limit-Reset` on successful responses, and paces later requests before a bucket
is exhausted. HTTP 429 responses retry the same request and pagination cursor until a bounded elapsed-time budget is
reached. HTTP 5xx responses and transport failures pause every endpoint family org-wide before the request is
retried.

Fan-out resources use explicit page sizes where Okta documents safe maxima. Expanded group collection requests 200
rows per page, application-user collection requests 500 rows per page, application-group assignment collection
requests 200 rows per page, group-push mapping collection requests 1,000 rows per page, and identity-provider user
collection requests 200 rows per page. MFA factor collection costs one request per covered user; in large
organizations it can be restricted to privileged users with `limit_user_mfa_collection`. Application-group
assignments are collected from each application's public
assignment endpoint and retain Okta's assignment timestamp, priority, and profile field names without publishing
assignment profile values to the graph. Rows stream to DLT; an exhausted required request fails the collection so DLT
does not publish an incomplete replacement. If the initial expanded group page repeatedly times out, the collector
retries that first page with successively halved limits before failing. With the default configuration, that sequence
is 200, 100, then 50.

`saml_group_eligibility_mode` defaults to `expanded`, which preserves the existing per-user SAML eligibility output.
`shadow` additionally emits non-traversable v0.4 `SAML_EligibleFor` evidence from native `Okta_Group` nodes to the
corresponding `SAML_FederationProvider`. Shadow facts reuse the authoritative public application-group assignment
collection and the existing one-hop `Okta_MemberOf` topology; they deliberately declare all coverage dimensions as
`unproven` and cannot replace the expanded user facts or become authoritative.

The defaults can be adjusted in `.dlt/config.toml` under
`[sources.source.okta]`. DLT environment variables may override the same
non-secret settings:

| Environment variable | Default | Purpose |
| --- | ---: | --- |
| `SOURCES__SOURCE__OKTA__APPLICATIONS_PAGE_SIZE` | `200` | Applications per page, from 1 through 200 |
| `SOURCES__SOURCE__OKTA__APPLICATION_USERS_PAGE_SIZE` | `500` | Application users per page, from 1 through 500 |
| `SOURCES__SOURCE__OKTA__GROUPS_PAGE_SIZE` | `200` | Expanded groups per page, from 1 through 200 |
| `SOURCES__SOURCE__OKTA__APPLICATION_GROUP_ASSIGNMENTS_PAGE_SIZE` | `200` | Application-group assignments per page, from 20 through 200 |
| `SOURCES__SOURCE__OKTA__SAML_GROUP_ELIGIBILITY_MODE` | `expanded` | `expanded` preserves current output; `shadow` adds non-authoritative v0.4 group eligibility evidence |
| `SOURCES__SOURCE__OKTA__GROUP_PUSH_MAPPINGS_PAGE_SIZE` | `1000` | Group push mappings per page, from 1 through 1,000 |
| `SOURCES__SOURCE__OKTA__IDENTITY_PROVIDER_USERS_PAGE_SIZE` | `200` | Identity-provider users per page, from 1 through 200 |
| `SOURCES__SOURCE__OKTA__LIMIT_APP_USER_COLLECTION` | `false` | Collect application users only for always-collected app types and listed application IDs |
| `SOURCES__SOURCE__OKTA__APP_USER_COLLECTION_APP_IDS` | `[]` | Additional application IDs whose users are collected when the limit is enabled |
| `SOURCES__SOURCE__OKTA__LIMIT_USER_MFA_COLLECTION` | `false` | Collect MFA factors only for privileged users (direct role assignees and admin-group members) instead of every user; factor collection costs one request per covered user |
| `SOURCES__SOURCE__OKTA__ENDPOINT_CONCURRENCY` | `32` | Maximum simultaneous requests per endpoint family |
| `SOURCES__SOURCE__OKTA__ORG_CONCURRENCY` | `32` | Maximum simultaneous requests across all endpoint families, kept under Okta's per-org concurrency limit (35 on Integrator Free, 75 on production orgs) |
| `SOURCES__SOURCE__OKTA__RATE_LIMIT_MAX_ELAPSED_SECONDS` | `900` | Maximum elapsed retry window for an individual 429 request |
| `SOURCES__SOURCE__OKTA__RATE_LIMIT_REMAINING_RESERVE` | `1` | Requests held in reserve when pacing against a rate-limit window |

Application-user collection is the largest request volume in big tenants. With
`limit_app_user_collection = true`, the collector requests `/api/v1/apps/{id}/users` only for
application types listed in `ALWAYS_COLLECTED_APP_USERS` (Active Directory, LDAP Interface,
Okta Org2Org, Microsoft Office 365, the OIN apps parsed for hybrid authentication or SAML
normalization, and apps commonly assigned in customer tenants) and for the application IDs in
`app_user_collection_app_ids`. Application-group assignments are still collected for every
application. Skipped applications keep their nodes, group-based assignment edges, and
application-level hybrid edges, but lose the edges derived from individual user assignments:
direct user `Okta_AppAssignment`, sync, and user-specific hybrid sign-on edges.

## Estimating the node count

To estimate how many nodes a full collection would add to BloodHound without running one, set
`node_counts_only = true` under `[sources.source.okta]` in `.dlt/config.toml`, or set the
`SOURCES__SOURCE__OKTA__NODE_COUNTS_ONLY=true` environment variable, and run the collect command
from the CLI:

```bash
openhound collect okta ./node-count
```

The collector then requests only the resources that become nodes and prints the number of rows
collected for each node kind that has any, followed by an `Estimated node count:` total line.
Group memberships, application user and group assignments, MFA factors, role assignments,
resource-set members, policy mappings, and identity-provider users are not requested, which removes
most of the collection time in large organizations. The same credentials and Okta permissions as a
full collection are needed.

The result is an estimate. Role assignment nodes are not counted, and several identity providers
that trust the same SAML issuer are counted once each. The output directory holds a partial
collection without the data that edges are built from, so do not convert it into a graph, and do
not enable the setting for the scheduler.

## Optional collection performance telemetry

Collection telemetry is disabled by default. When enabled in `config.toml`, it
writes bounded, value-free JSONL diagnostics to a local directory without
requiring DEBUG logging, an external service, an additional Okta permission, or
an additional request. The same configuration applies to interactive,
scheduled, and containerized `openhound collect okta` invocations.

```toml
[sources.source.okta.telemetry]
enabled = true
output_directory = "./telemetry"
reporting_interval_seconds = 60
max_file_bytes = 10485760
max_interval_records = 1440
queue_capacity = 16
```

Keep `output_directory` outside the collection raw-data directory. The
collector rejects an unsafe nested telemetry location so diagnostics cannot be
discovered, converted, or uploaded as Okta collection data. Each collection
creates `openhound-okta-<opaque-run-id>.jsonl`; disabling telemetry creates no
artifact.

Environment variables use the equivalent nested DLT names, such as
`SOURCES__SOURCE__OKTA__TELEMETRY__ENABLED=true` and
`SOURCES__SOURCE__OKTA__TELEMETRY__OUTPUT_DIRECTORY=/diagnostics`. Environment
values take precedence over `config.toml`; omitted values use the defaults
shown above. Reporting intervals must be positive, `max_file_bytes` must be at
least 65,536, `max_interval_records` must be at least 1, and `queue_capacity`
must be at least 2.

The artifact separates concurrency-slot waits, proactive pacing, retry
backoff, and HTTP execution. HTTP execution includes response-body transfer but
not JSON decoding or downstream row conversion. Wait distributions are summed
worker samples, not additive wall-clock attribution. Pages and rows are API
yield progress and do not mean DLT committed the output. Collector endpoint
families mirror Okta's bucket layout as observed in one org; they are not verified against the provider at runtime. In particular,
zero HTTP 429 responses does not prove that quota was unused.

The summary records DLT's effective `extract_workers` and
`extract_max_parallel_items` values as well as the Okta settings above. Put
shared worker tuning under `[extract]` in the same `config.toml`, or use
`[sources.source.okta.extract]` when the override is intentionally scoped to
this source. The reported values use DLT's source-scoped resolution and include
the values from whichever TOML scope wins. Do not use telemetry artifacts from
different settings as direct performance pairs.

The first record marks the run incomplete, periodic interval records retain
useful progress after interruption, and a normal end adds a concise complete
summary. Output truncation, dropped records, and exporter failure are explicit
and value-free. A telemetry write failure is logged but never changes request,
retry, or collection failure behavior. See
[`docs/collection-performance-telemetry.md`](docs/collection-performance-telemetry.md)
for the record contract, interpretation, troubleshooting, representative
collection benchmark, and separate recorder microbenchmark.
