# SAML nodes and edges

This page describes the `SAML_*` nodes and edges that `openhound-okta` writes.
For the SAML routes of catalog integrations, see the [OIN route evidence and
resolver contract](saml-oin-route-evidence.md).

## Upgrade from an earlier collector version

The collector now writes the `SAML_*` nodes with `openhound-saml-producer`. The
library gives each of these nodes a new ID. An earlier collector version wrote
the same nodes with other IDs. BloodHound adds the data of an upload to the
graph. It does not remove nodes that the new upload no longer contains.

### Node IDs that change

All seven `SAML_*` node kinds that the collector writes get a new ID.

| Node kind | Earlier ID | New ID |
| --- | --- | --- |
| `SAML_FederationProvider` | `OKTA:SAML:PROVIDER:<application ID>` | UUID |
| `SAML_ServiceProvider` | `OKTA:SAML:SERVICE-PROVIDER:<identity provider ID>` | UUID |
| `SAML_ClaimMapping` | `OKTA:SAML:CLAIM-MAPPING:<application ID>:<number>` | UUID |
| `SAML_Issuer` | `OKTA:SAML:ISSUER:<application ID>` or `OKTA:SAML:TRUSTED-ISSUER:<hash>` | UUID |
| `SAML_AssertionConsumerService` | `OKTA:SAML:ACS:<application ID>:<number>` or `OKTA:SAML:SP-ACS:<identity provider ID>:<number>` | UUID |
| `SAML_AccountResolutionRule` | `OKTA:SAML:ACCOUNT-RESOLUTION-RULE:<identity provider ID>` | UUID |
| `SAML_AccountResolutionField` | `OKTA:SAML:ACCOUNT-RESOLUTION-FIELD:<identity provider ID>:LOGIN` | UUID |

Every earlier ID starts with `OKTA:SAML:`. Every new ID is a UUID. A UUID has no
colon, so the two forms never match.

These parts keep their ID:

- All `Okta_*` nodes, including `Okta_Application`, `Okta_IdentityProvider`, and
  `Okta_User`.
- All `Okta_*` edges.
- The names of all node kinds and edge kinds. No kind is renamed or removed.

Every `SAML_*` edge has a `SAML_*` node at one end or at both ends. All `SAML_*`
edges therefore point to the new nodes after an upgrade.

### What you see after the first upload

BloodHound keeps the earlier nodes and their edges, and adds the new nodes and
their edges. Each native Okta object then has two SAML nodes: one with the
earlier ID and one with the new ID. An Okta node, such as `Okta_Application` or
`Okta_User`, has `SAML_*` edges to the earlier node and to the new node. Each
set of nodes has its own route edges (`SAML_IssuesAssertionsTo` and
`SAML_HasAssertionConsumerService`). The counts of `SAML_*` nodes and edges stay
higher until you remove the earlier nodes.

### Roll back to an earlier collector version

A collection by this version writes the source field `appuser.userName` on the
claim mapping of an application user name NameID. The lookup of this version
keeps that field. An earlier converter sees a conflict with the `source.login`
template, and it writes an incomplete `SAML_EligibleFor` edge with the reason
`okta_assertion_value_unresolved` for each assignment of the application. The
log has no line for this.

After a rollback, collect again with the earlier collector version. Then run the
preproc phase and the convert phase. Running the preproc phase alone does not
help. It copies the rows of the collection, and the rows of a collection by this
version still declare `appuser.userName`.

### Find the earlier nodes

This query selects only the earlier nodes:

```cypher
MATCH (n:SAML)
WHERE n.objectid STARTS WITH 'OKTA:SAML:'
RETURN n
```

Only the earlier collector versions write an ID that starts with `OKTA:SAML:`.
The new IDs are UUIDs, so the query cannot select a new node. To count the
earlier nodes, replace `RETURN n` with `RETURN count(n)`.

### Remove the earlier nodes

BloodHound Enterprise removes the earlier nodes without an action from you.
Reconciliation deletes each node that no upload refreshed within the retention
period. The default period is 7 days. The new uploads do not contain the
earlier nodes, so Enterprise deletes them after that period. An edge cannot
stay without its two nodes, so the earlier edges go with the nodes.
Reconciliation must be on, which is the default. Cypher delete queries are not
available on BloodHound Enterprise tenants.

BloodHound Community Edition does not delete nodes after a retention period.
Use one of these two ways:

- Start with a new, empty instance and upload the data of the new collector
  version only.
- Remove the earlier nodes with a Cypher delete query. The query removes the
  earlier nodes of all Okta organizations in the graph. Before you delete,
  upload a collection of the new collector version for each of these
  organizations. Make sure that each collection completed and that its log
  shows no SAML warning that you did not expect. A node that the new
  collection did not write has no replacement after the delete. The count of
  earlier nodes does not show this. To check an application, open its
  `Okta_Application` node. Make sure that its `SAML_Implements` edge goes to a
  provider node with a UUID, and that this provider node has a `SAML_IssuesAs`
  edge. Follow these steps:

  1. Set `enable_cypher_mutations` to `true` in the BloodHound configuration
     (environment variable `bhe_enable_cypher_mutations`). Restart BloodHound.
  2. Sign in as a Power User or an Administrator.
  3. Run the count query from the section above. Record the count.
  4. Run this query in Cypher search on the Explore page:

     ```cypher
     MATCH (n:SAML)
     WHERE n.objectid STARTS WITH 'OKTA:SAML:'
     DETACH DELETE n
     ```

  5. Run the count query again. The count must be 0.

  The query removes the earlier nodes and all edges that touch them. It does
  not select a node with a new ID, an `Okta_*` node, or a node of a different
  collector.

Do not use the Database Management page to remove these nodes. Each of its
options removes more than the earlier nodes:

- **Sourceless data** removes every node that has no registered source kind. The
  collector files do not name a source kind. If nothing else registered the
  `Okta` and `SAML` kinds, this option removes all `Okta_*` and `SAML_*` nodes,
  new and earlier.
- Deleting a source kind removes every node of that kind. The new `SAML_*` nodes and the
  `SAML_*` nodes of other collectors have the same `SAML` kind as the earlier
  nodes.
- **All data** removes the whole graph.

## Inbound SAML nodes and edges

The `SAML_*` nodes and edges of an inbound identity provider (Okta as the
service provider) come from `openhound-saml-producer`. The library gives each
ID. The service provider node ID comes from the identity provider ID and the
Okta organization. The issuer ID comes from the entity ID, and the ACS route ID
comes from the ACS URL and the service provider entity ID. Surrounding
white space is not part of an issuer or route string. Different Okta tenants
that see the same issuer or route therefore write the same shared node.

The route edge `SAML_HasAssertionConsumerService` carries `binding`, `index`,
`is_default`, and `route_source`. One endpoint (ACS URL and SP entity ID) gives
one route edge. The SP metadata of Okta can list one URL in more than one entry.
SAML Metadata 2.0, section 2.2.3, says that the index permits "the indexing of
otherwise identical endpoints". The collector saves each entry, and the
conversion merges the entries of an endpoint. A property that one entry states
is kept. When entries state different values, the edge leaves the property out,
and the log has one `saml fact problem` line with the reason
`route_properties_differ`. The collector does not select a value. The binding,
the index, and the default flag say how a request selects the endpoint (SAML
Metadata 2.0, sections 2.2.2 and 2.4.4; SAML Core 2.0, section 3.4.1).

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

Every `SAML_ServiceProvider` node has `omitted_facts`. The list is empty when no
fact is left out.

The library IDs differ from the IDs of earlier collector versions. See
[Upgrade from an earlier collector version](#upgrade-from-an-earlier-collector-version).

## Outbound SAML nodes and edges

The `SAML_*` nodes and edges of an Okta application that is a SAML identity
provider come from `openhound-saml-producer`. The library gives each ID. The
provider node ID comes from the Okta organization and the application ID. The
issuer ID comes from the entity ID, and the ACS route ID comes from the ACS URL
and the service provider entity ID. Two applications with the same issuer or
route write the same shared node.

The route edge `SAML_IssuesAssertionsTo` carries `binding`, `index`,
`is_default`, and `route_source`. One endpoint (ACS URL and SP entity ID) gives
one route edge. A property that one row of the endpoint states is kept. When
rows state different values, the edge leaves the property out, and the log has
one `saml fact problem` line with the reason `route_properties_differ`. The
Single sign-on URL has no index, and Okta documents it as the default ACS.

When the collector cannot prove a fact, it leaves the fact out. The
`SAML_FederationProvider` node then lists a reason code in `omitted_facts`, and
the log has one `saml fact problem` line with the application ID.

Every `SAML_FederationProvider` node has `omitted_facts`. The list is empty when
no fact is left out.

| Code | Case |
| --- | --- |
| `okta_issuer_omitted_no_concrete_value` | The issuer is an unresolved expression, has no evidence, or the metadata and the settings give different values. The log detail names the case. |
| `okta_issuer_omitted_invalid_value` | The issuer is blank or has a line feed. |
| `okta_route_omitted_missing_evidence` | The settings give no ACS URL or no SP entity ID, or a catalog route cannot be resolved. |
| `okta_route_omitted_invalid_endpoint` | An ACS URL or an SP entity ID is blank or has a line feed. |
| `okta_route_omitted_missing_row` | The provider row names a route that the collection did not save. |
| `issuer_omitted_missing_row`, `route_omitted_conflicting_properties` (standard) | The issuer row is missing, or the explicit settings and the catalog route give different values. |

A `SAML_EligibleFor` edge keeps the families that the collector cannot read in
`incomplete_match_value_fields`. It also has `incomplete_reason`, the first
that applies:

| `incomplete_reason` | The family is incomplete because |
| --- | --- |
| `okta_claim_mappings_unavailable` | The collection has no claim mapping rows for the application. |
| `okta_source_user_unavailable` | The collection has no usable profile of the user. |
| `okta_application_user_name_unavailable` | The NameID is the application user name (see [The NameID value](#the-nameid-value)), and the assignment has none. |
| `okta_assertion_value_unresolved` | The expression is not a plain profile field, the profile has no value, or the value has the wrong form. |

A claim value that depends on a group test and cannot be proven has the reason
`okta_group_membership_unproven`. A claim value or an eligibility edge with more
than 256 values keeps no value. The claim value has the reason
`value_list_over_limit`.

The log has one `saml fact problem` line for a cause that belongs to one object.
A user with no usable profile has one line for each assignment
(`okta_source_user_unavailable`), an assignment with no application user name has
one line (`okta_application_user_name_unavailable`), and a user whose values pass
the limit has one line (`value_list_over_limit`). An application with no claim mapping rows has
one line with the application ID (`okta_claim_mappings_unavailable`). The log has
no line for `okta_assertion_value_unresolved` and `okta_group_membership_unproven`.
The collector cannot tell at the provider whether the cause is the application
or the user, and a line for each assignment would hide the other lines. The mark
on the edge is the signal.

### The NameID value

The NameID value of an assignment is the application user name of that assignment
(`credentials.userName` of the application user row). The collector uses it in
two cases:

- The application has no `subjectNameIdTemplate`. The claim mapping has the origin
  `application_user_name`. The user name template of the application (for
  example `${source.login}` or `${fn:substringBefore(source.login, "@")}`) says how
  Okta built the name. The collector does not evaluate it.
- The `subjectNameIdTemplate` is `${user.userName}` (or `${appuser.userName}`).

In both cases the value is written exactly as Okta returns it, and the source
field is `appuser.userName` (Okta's name for the value) on the claim mapping node
and on the edges. It adds no API call and no query. The profile login that the
email rule uses is in the user row that the collector already reads for the
assignment.

The NameID Format decides where the value goes:

| NameID Format | Where the value goes | Missing or blank value |
| --- | --- | --- |
| `unspecified` (or `unknown`) | `match_values` and `scoped_exact_match_values`. Also `email_match_values` when the email rule below applies. | `scoped_exact_match_values` is incomplete with the reason `okta_application_user_name_unavailable`. The log has one line. |
| `persistent` | `match_values` and `scoped_exact_match_values` | The same as `unspecified` |
| `emailAddress`, configured | `match_values` and `email_match_values`. The email value is in lower case, for any value, with no test of its shape. | `email_match_values` is incomplete with the reason `okta_application_user_name_unavailable`. The log has one line. |
| `transient` | `match_values` and `unsafe_match_values`. The `SAML_HasClaimValue` edge keeps the value as unsafe evidence. | No mark on the `SAML_EligibleFor` edge and no log line. The `SAML_HasClaimValue` edge is incomplete, with no reason. |

The `SAML_EligibleFor` edge has the value. For the `unspecified`, `persistent`,
and `emailAddress` formats, the collector writes no `SAML_HasClaimValue` edge
for this NameID. For `transient`, it writes one.

Every `SAML_EligibleFor` edge and every v0.3 `SAML_HasClaimValue` edge has
`unsafe_match_values`. The list is empty when the edge has no unsafe value.

The email rule for an `unspecified` NameID is the existing `source.login` rule.
The value goes in `email_match_values` when the user name template of the
application is `source.login`, the value is email-shaped (one `@`, with no space
or control character), and the value equals the profile login of the user after
trimming and case folding. It does not go in when the template is another field
or a function (for example `appuser.userName`), when the value differs from the
profile login, or when the profile has no login. The email rule for application
user names is under review in SpecterOps/saml-og-research#273.

An assignment with no application user name, or a blank one, has no value. The
collector does not use the login or the email in its place, and the conversion
continues. The table shows the mark for each format.

The v0.4 shadow mode declares no projection for this mapping. The contract
profile `openhound_okta_principal_property_v1` projects properties of the
`Okta_User` node only, and the application user name is a property of the
assignment. The value stays in the per-assignment edge. A collection of an
earlier version has the template field (for example `source.login`) as
`source_property` of this mapping. The convert phase now writes
`appuser.userName` instead, so the collection need not run again.

- **Provider behavior.** The Okta API reference for Application Users describes
  `credentials.userName` as "The user's username in the app", and says that the
  application template "defines the default username generated when a user is
  assigned to that app". The Okta support article on `user_name_template` and
  `subject_name_id_template` says: "By default, this will be 'user.userName',
  which will be the same value as user_name_template". These quotes are from
  research `SpecterOps/saml-og-research#262`. This change did not read the pages
  again.
- **Evidence.** The OIN lab of `SpecterOps/GlobalTechRange#1914` (Okta
  Preview2, 2026-12-11) and the sign-in of `SpecterOps/GlobalTechRange#1947`
  (Okta Preview1, 2026-12-11) show an application `amazon_aws` that sends the
  application user name as the NameID. The four cases of
  `SpecterOps/GlobalTechRange#1948` (Okta Preview1, captured 2026-12-14, collector
  `818f777`) each have an application user name that differs from the login and
  the email. In each case Okta sent the application user name:

  | Case | Application user name rule | NameID that Okta sent |
  | --- | --- | --- |
  | A | Built-in prefix template, group assignment | `tomasz.kowalski` |
  | B | `${source.login}`, name set by hand | `tzielinski-workshops` |
  | C | Prefix template, `subjectNameIdTemplate` = `${user.userName}` | `tomasz.zielinski` |
  | D | Custom expression | `ps-tomasz.zielinski` |

- **Gaps.** No sign-in shows a service provider account that accepts a short
  NameID. The four receivers are staging addresses. No capture covers an
  application with a `subjectNameIdTemplate` other than `${user.userName}` and
  an application user name that differs from the profile. The captures of
  `SpecterOps/GlobalTechRange#2056` show the application user name as the NameID
  value for the seven catalog application types, Slack included (see
  [The NameID Format](#the-nameid-format) and the
  [evidence page](saml-oin-route-evidence.md)).

A transient NameID value is on the `SAML_EligibleFor` edge in `match_values` and
`unsafe_match_values`. The claim value edge keeps it too.

### The NameID Format

The Okta API returns `subjectNameIdFormat` only when someone set it. When it is
empty, Okta still sends a format, and the format depends on the application
type. The collector takes the format in this order:

| Case | NameID Format of the claim mapping | `okta_name_id_format_source` |
| --- | --- | --- |
| `subjectNameIdFormat` is set | The configured format. `format_was_omitted` is false. | `okta_configured` |
| It is empty, and the OIN catalog has a default for the application type | The catalog format. `format_was_omitted` is true. | `oin_catalog` |
| It is empty, and the catalog has no entry (a custom application, or an OIN application with no evidence) | The literal value `unknown`. See below. `format_was_omitted` is true. | `unknown` |

The catalog is in `src/openhound_okta/oin_routes/catalog.py`. It has seven
application types, each with its evidence and the date of that evidence. The
[evidence page](saml-oin-route-evidence.md#nameid-format-defaults) lists them.
The catalog adds no API call and no query. The collector reads it once for each
application, not for each user.

An application type moves to the row of the table in [The NameID value](#the-nameid-value)
that its format names. A Slack application with no configured format is a
`persistent` application.

A catalog `emailAddress` format is the exception. A Miro or Zoom application
with no configured format has the `emailAddress` format on its claim mapping
node, but its value uses the `unspecified` row of the table: `match_values` and
`scoped_exact_match_values`, and `email_match_values` only when the email rule
for `unspecified` applies. Okta sent a value that is not an email address with
this format (`tzielinski-workshops`, SpecterOps/GlobalTechRange#1948, case B),
so the format does not show that the value is an email address. The rule for
such a value is under review in SpecterOps/saml-og-research#273. A configured
`emailAddress` format keeps the `emailAddress` row.

When the format is not known, the `format` property of the claim mapping node is
the literal text `unknown`. It is not a SAML URI. Okta's API does not return the
default format of an application type, and the catalog has no entry for it. The
value is not the SAML 1.1 `unspecified` URI, because Okta did not say that it
sent that format. `format_was_omitted` is true, and `okta_name_id_format_source`
is `unknown`. The collector treats `unknown` like `unspecified` for the NameID
value: it matches none of the `transient`, `persistent`, or `emailAddress`
checks, so the value goes where the `unspecified` row of the table says. A rule
that names a SAML format does not match a mapping with the format `unknown`. A
saved collection of an earlier version keeps the format that it holds. The
collection must run again to use the catalog.

The `SAML_EligibleFor` edge has `assignment_source` (`direct_assignment` for a
user assignment, `group_assignment` for a group assignment) and the extra
`okta_source_properties`. The claim mapping node has `okta_expression`,
`okta_mapping_origin`, and `okta_name_id_format_source`. The provider node has
`okta_app_name` and `okta_app_status`.

The title of a claim mapping node is in `name` and `displayname`. The title is
the provider label, a colon, and the claim name, for example
`AWS Role string:NameID`. The provider label is the application label without
its outer spaces. If the label is blank or has spaces only, it is the
application name. The provider node has the same text in its `name`. The
`claim_name` property keeps the claim name alone, and the node ID does not use
the title. The next collection changes the title of each claim mapping node
that is already in the graph.

## v0.4 shadow SAML output

The setting `saml_group_eligibility_mode` is `expanded` by default. The shadow
mode adds three v0.4 facts. It changes none of the other output. The expanded
user edges of the application stay in the graph, so the shadow facts give no
sign-in path.

- **Group grants.** For each active SAML application, the provider asset writes
  one `SAML_EligibleFor` edge from each assigned `Okta_Group` to the provider.
  The profile is `openhound_okta_group_membership_v1`: the group node is the set,
  and the `Okta_MemberOf` edges give the members. The library builds the edges
  (`set_grant_edges`). All five coverage values are `unproven`, and the policy is
  `static_incomplete`. The correlator then keeps the expanded user edges as the
  authority.
- **Reachability.** Each `Okta_User` node has `saml_principal_reachability_state`.
  `ACTIVE`, `PROVISIONED`, `PASSWORD_EXPIRED`, and `RECOVERY` give `enabled`.
  `LOCKED_OUT`, `SUSPENDED`, `DEPROVISIONED`, and `STAGED` give `blocked`. Any
  other status gives `unknown`.
- **Projection.** A claim mapping that is a direct `source.*` or `user.*` field
  has the projection properties. A transform or an `appuser.*` value has none.
  A NameID that is the application user name of the assignment has none (see
  [The NameID value](#the-nameid-value)).

The identity keys of a grant come from every group of the policy. If the
collector cannot write the whole policy, it writes no grant for the application.
The provider node then has one code in `omitted_facts`, and the collector writes
one log line with the application ID. The expanded user edges of the application
stay.

| Code | Case |
| --- | --- |
| `okta_set_grants_omitted_missing_row` | An assigned group has no collected group row. |
| `okta_set_grants_omitted_over_limit` | More than 4,096 groups are assigned. The contract does not allow more. |
| `okta_set_grants_omitted_lookup_outdated` | The lookup file has no `saml_group_assignment_sets` table, because an older version wrote it. Run the preproc phase again. |

The first code has a limit. The native `Okta_AppAssignment` conversion of the
same assignment raises an error when the group has no collected row, and the
convert phase stops, so the graph is not complete. The other two cases do not
stop the convert phase.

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
The work items are `SpecterOps/saml-og-research#88` and, for
`RoleSessionName`, `SpecterOps/saml-og-research#260`.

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
- **Route.** Okta returns no ACS URL and no audience for this application. The
  catalog gives the SP entity ID `urn:amazon:webservices` in three cases:
  - The commercial type (`aws.amazon`) with no `overrideAcsURL`. The ACS is
    `https://signin.aws.amazon.com/saml`.
  - The commercial type with a valid `overrideAcsURL`. The ACS is that URL.
  - The GovCloud type (`amazonaws-us-gov`) with no `overrideAcsURL`. The ACS is
    `https://signin.amazonaws-us-gov.com/saml`.

  The schema permits only these two environment types. Other cases get no
  route. When an application stops meeting a case, for example after a change
  of `overrideAcsURL`, the collector stops writing its route. BloodHound does
  not remove the ACS node of an earlier upload when a new upload no longer
  contains it (see [Remove the earlier nodes](#remove-the-earlier-nodes)). The GovCloud route is marked as an observed Okta trace, not as a
  documented route. AWS documents the GovCloud audience
  `urn:amazon:webservices:govcloud`, which differs from the audience that Okta
  sends, and no sign-in shows that AWS GovCloud accepts it. The evidence
  is in the [route evidence](saml-oin-route-evidence.md#aws-account-federation-route).
- **`RoleSessionName`.** The value is the application user name of the
  assignment (`credentials.userName` of the application user), written exactly
  as Okta returns it. It is not the login or the email of the user. The
  collector reads it from the application user rows that it already collects,
  for direct and for group assignments (see "Evidence" below). It adds no API
  call and no query. A user with no application user name, or a blank one, has
  an incomplete value with the reason `app_user_name_missing`. The collector
  logs one line for that user and continues. It does not use the login or the
  email in its place. A custom `RoleSessionName` statement on this application
  is kept. It is incomplete, because Okta does not say if the statement or the
  application user name wins.
- **Evidence for `RoleSessionName`.** The OIN lab of
  `SpecterOps/GlobalTechRange#1914` (Okta Preview2, 2026-12-11) made five
  assertions for `amazon_aws`. The test user had a different login, email, and
  application user name. In every assertion, `RoleSessionName` and the NameID
  were equal to the application user name of the assignment. For group
  assignments, a saved collection of `SpecterOps/GlobalTechRange#1663` shows that
  Okta returns `credentials.userName` on all 908 group-scope `amazon_aws`
  application user rows. Two sign-ins of `SpecterOps/GlobalTechRange#1947`
  (Okta Preview1, 2026-12-11) add proof with AWS. In the direct case, the
  application user name `cgreen` was different from the login and the email.
  Okta sent `cgreen` as `RoleSessionName` and as the NameID. AWS accepted the
  sign-in, and the session name in the AWS role ARN was `cgreen`. In the
  group-only case, Okta sent the application user name, and AWS accepted the
  sign-in. In that case the login and the application user name were equal,
  because the application user name template is `${source.login}`. Only the
  email was different. **Gap:** no sign-in of a group-assigned user has an
  application user name that is different from the login. The earlier sign-ins
  of the three range applications (`SpecterOps/GlobalTechRange#1904`) had one
  value for all three fields.
  The collector does not check the AWS rules for a session name (2 to 64
  characters of a limited set). A value outside those rules is written as
  collected.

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
| `app_user_name_missing` | The assignment has no application user name (`credentials.userName`), so the `RoleSessionName` value is empty. The login and the email are not used in its place. |
| `role_session_name_source_unproven` | A custom `RoleSessionName` statement exists. Okta does not say if it wins over the application user name (item 6). |
