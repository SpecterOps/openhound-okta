# Okta SAML graph baseline

`input.json` contains synthetic collection rows for two Okta tenants. The
row formats come from the 2026-12-04 Preview1 and Preview2 collections at
collector commit `6a0bad0`. The fixture uses synthetic IDs, users, groups,
and tenant domains. It uses no credentials from either collection.
[Collection work item](https://github.com/SpecterOps/GlobalTechRange/issues/1586)

The test builds the SAML collection tables from the application and identity
provider rows. It runs `openhound preprocess okta` and
`openhound convert okta` for each tenant. The test does not collect data from
Okta. Each baseline keeps every node, edge, and property from conversion.
The test sorts whole records, combines the output files, and removes the
converter's run timestamp, `last_seen`. It also removes the edge property
`traversable`, because OpenHound core 0.6 and later removes it from edges.

## Coverage

| Case | Evidence in the graph |
| --- | --- |
| Custom SAML applications | Persistent, transient, and omitted NameID Format. Attribute mappings include email, department, AWS `Role`, and `RoleSessionName`. |
| AWS `Role` string form | `00U-ALL` passes both clauses and has two proven pairs. `00U-PARTIAL` fails one clause. Its claim keeps one pair as evidence and has the reason `okta_null_clause_gives_empty_value`. |
| AWS `Role` list and fixed forms | The list gives two proven pairs when one clause passes. The fixed form gives one proven pair. |
| AWS Account Federation | The group mapping gives a proven `Role` pair. The `RoleSessionName` claim of the group-assigned user holds the application user name (`credentials.userName`) and is complete. |
| Inbound SAML identity provider | The second tenant has one directly linked account, one account with login evidence for the rule, a trusted issuer, and an assertion consumer service. |
| Group eligibility | Expanded mode has the v0.3 user edges. Shadow mode adds four v0.4 group operands and keeps the v0.3 edges. A suspended user stays in the group but has no user eligibility edge. Another member has no collected application assignment. |
| App catalog routes | Asana, both GitHub routes, GlobalProtect, Jamf Pro, both Miro routes, Okta Org2Org, Slack, and Zoom. AWS Account Federation has the commercial, ACS override, and GovCloud routes, and a GovCloud application with an override that gets no route. The fixture also covers explicit settings and inbound metadata. |

The current collector reads user-to-group memberships. It emits no nested
group links or explicit exclusions for individual users. The shadow group
operands show `principal_exclusion_coverage: unproven`. The fixture
represents the available evidence with overlapping groups and a member
with no application assignment.

## Repeated edges

Both baselines contain the same two repeated pairs. Each starts at
`00U-ALL` and ends at `00U-TARGET` by exact ID. The two synthetic Org2Org
assignments point to the same user in the second tenant.

| Kind | Difference between the two records |
| --- | --- |
| `Okta_OutboundSSO` | `properties.mode` is `OPENID_CONNECT` in one record and `SAML_2_0` in the other. All other properties are equal. |
| `Okta_UserSync` | All properties are equal. |

There are no repeated `SAML_*` edges in either baseline. The test keeps
both records of each pair for the later change.
[Repeated-edge work item](https://github.com/SpecterOps/saml-og-research/issues/188)

## Run the test

```sh
uv run pytest tests/test_saml_baseline.py
```

To record new expected output after a change, run this command and review
the graph diff.

```sh
UPDATE_SAML_BASELINE=1 uv run pytest tests/test_saml_baseline.py
```
