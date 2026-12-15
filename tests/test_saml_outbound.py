"""Outbound SAML facts: the graph that the library builds from collected rows."""

import logging
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
from openhound_saml_producer.testing.conformance import assert_conformant

from openhound_okta.kinds import edges as ek
from openhound_okta.models.saml import (
    saml_acs_rows,
    saml_claim_mapping_rows,
    saml_issuer_row,
)
from openhound_okta.models.saml_common import PRODUCER
from openhound_okta.models.saml_outbound import (
    SamlAssertionConsumerService,
    SamlClaimMapping,
    SamlIssuer,
    outbound_assignment_edges,
)
from tests.test_saml import (
    _SamlLookup,
    _application,
    _application_user,
    _claim_mapping,
    _provider,
)


def _without_none(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _without_none(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_without_none(v) for v in value]
    return value


def _convert(
    app: Any, tmp_path: Path, *, shadow: bool = False, **groups: tuple[str, ...]
) -> tuple[list[dict], list[dict]]:
    """Convert the rows of one application and check the output."""
    provider = _provider(app, tmp_path, **groups)
    if shadow:
        provider._extras = {
            "tenant": "Example.Okta.Test",
            "saml_group_eligibility_mode": "shadow",
        }
    assets: list[Any] = [provider]
    for model, rows in (
        (SamlIssuer, [saml_issuer_row(app)]),
        (SamlAssertionConsumerService, saml_acs_rows(app)),
        (SamlClaimMapping, saml_claim_mapping_rows(app)),
    ):
        for row in rows:
            if row:
                asset = model.model_validate(row)
                asset._lookup = provider._lookup
                assets.append(asset)
    nodes = [asdict(asset.as_node) for asset in assets if asset.as_node]
    edges = [asdict(edge) for asset in assets for edge in asset.edges]
    nodes, edges = _without_none(nodes), _without_none(edges)
    assert (
        assert_conformant(
            {"graph": {"nodes": nodes, "edges": edges}}, producer=PRODUCER
        )
        == []
    )
    keys = [(e["start"]["value"], e["kind"], e["end"]["value"]) for e in edges]
    assert len(keys) == len(set(keys)), "one edge for each start, kind, and end"
    return nodes, edges


def _provider_node(nodes: list[dict]) -> dict:
    return next(n for n in nodes if "SAML_FederationProvider" in n["kinds"])[
        "properties"
    ]


def test_outbound_graph_is_conformant_and_has_one_edge_for_each_route(
    tmp_path: Path,
) -> None:
    # The Single sign-on URL is repeated as an additional endpoint. It is one route.
    url = "https://sp.example.test/saml/consume"
    app = _application(
        settings={
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "ssoAcsUrl": url,
                "audience": "https://sp.example.test/saml",
                "acsEndpoints": [{"url": url, "index": 2, "binding": "HTTP-POST"}],
            },
        }
    )

    nodes, edges = _convert(app, tmp_path)

    (route,) = [e for e in edges if e["kind"] == ek.SAML_ISSUES_ASSERTIONS_TO]
    # One row states the index and the binding, so the route keeps them.
    assert (route["properties"]["index"], route["properties"]["binding"]) == (
        2,
        "HTTP-POST",
    )
    assert route["properties"]["is_default"] is True
    assert _provider_node(nodes)["omitted_facts"] == []


def test_rows_of_one_endpoint_that_disagree_leave_the_property_out(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The route leaves out index.

    The provider node keeps omitted_facts as an empty list.
    """
    url = "https://sp.example.test/saml/consume"
    app = _application(
        settings={
            "app": {},
            "signOn": {
                "idpIssuer": "http://www.okta.com/exk123",
                "audience": "https://sp.example.test/saml",
                "acsEndpoints": [{"url": url, "index": 1}, {"url": url, "index": 2}],
            },
        }
    )

    with caplog.at_level(logging.WARNING):
        nodes, edges = _convert(app, tmp_path)

    (route,) = [e for e in edges if e["kind"] == ek.SAML_ISSUES_ASSERTIONS_TO]
    assert "index" not in route["properties"]
    assert _provider_node(nodes)["omitted_facts"] == []
    assert "route_properties_differ" in caplog.text


@pytest.mark.parametrize(
    ("label", "title"), [(" Team ", "Team"), ("   ", "custom_saml")]
)
def test_provider_and_claim_mapping_titles_use_one_label(
    tmp_path: Path, label: str, title: str
) -> None:
    sign_on = {"subjectNameIdTemplate": "${source.login}"}
    app = _application(label=label, settings={"app": {}, "signOn": sign_on})

    nodes, _ = _convert(app, tmp_path)

    names = [
        n["properties"]["name"] for n in nodes if "SAML_ClaimMapping" in n["kinds"]
    ]
    assert _provider_node(nodes)["name"] == title
    assert names == [f"{title}:NameID"]


def test_unknown_name_id_format_is_written_as_the_omitted_default_with_its_source(
    tmp_path: Path,
) -> None:
    sign_on = {"subjectNameIdTemplate": "${source.login}"}
    app = _application(settings={"app": {}, "signOn": sign_on})

    nodes, _ = _convert(app, tmp_path)

    (mapping,) = [n for n in nodes if "SAML_ClaimMapping" in n["kinds"]]
    properties = mapping["properties"]
    assert properties["format"].endswith("1.1:nameid-format:unspecified")
    assert properties["format_was_omitted"] is True
    assert properties["okta_name_id_format_source"] == "not_known"


def test_provider_names_the_facts_that_it_omits(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    app = _application(
        settings={
            "app": {},
            "signOn": {"idpIssuer": "http://www.okta.com/${org.externalKey}"},
        }
    )

    with caplog.at_level(logging.WARNING):
        nodes, edges = _convert(app, tmp_path)

    # The provider asset logs the cause of the eligibility marks one time.
    assert "reason=okta_claim_mappings_unavailable kind=Okta_Application" in caplog.text
    assert _provider_node(nodes)["omitted_facts"] == [
        "okta_issuer_omitted_no_concrete_value",
        "okta_route_omitted_missing_evidence",
    ]
    assert [e["kind"] for e in edges] == [ek.SAML_IMPLEMENTS]


def test_a_claim_value_over_the_limit_is_written_without_its_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    roles = [f"arn:aws:iam::1:role/r{i}" for i in range(257)]
    evidence = {
        "match_values": [], "unsafe_match_values": [], "source_properties": [],
        "incomplete_match_value_fields": [], "incomplete_reason": None,
        **{name: [] for name in ("email_match_values", "upn_match_values", "entra_object_id_match_values", "scoped_exact_match_values")},
        "claim_values": [{
            "mapping_id": "okta:saml:claim-mapping:0oa_saml:1", "match_values": roles,
            "canonical_match_values": roles, "unsafe_match_values": [], "incomplete": False,
            "source_property": None,
        }],
    }  # fmt: skip

    with caplog.at_level(logging.WARNING):
        edges = list(
            outbound_assignment_edges(
                _SamlLookup(), user_id="00u_saml_user", app_id="0oa_saml", app_name="custom_saml",
                scope="USER", source_field=None, evidence=evidence,
            )
        )  # fmt: skip

    claim = next(e for e in edges if e.kind == ek.SAML_HAS_CLAIM_VALUE).properties
    assert claim.match_values == [] and claim.canonical_match_values == []
    assert (
        claim.incomplete is True and claim.incomplete_reason == "value_list_over_limit"
    )
    assert "value_list_over_limit" in caplog.text


def test_an_eligibility_edge_without_values_is_not_logged_for_each_assignment(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app_user = _application_user(app_status="ACTIVE")
    app_user._lookup = _SamlLookup(
        status="ACTIVE",
        source_profile={"login": "a"},
        claim_mappings=(
            _claim_mapping(0, expression="${user.nope}", source_property="user.nope"),
        ),
    )

    with caplog.at_level(logging.WARNING):
        edges = list(app_user.edges)

    assert ek.SAML_ELIGIBLE_FOR in [e.kind for e in edges]
    assert "match_values_empty" not in caplog.text


def test_an_assignment_without_an_application_user_name_is_incomplete_and_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app_user = _application_user(app_status="ACTIVE", credentials={})
    app_user._lookup = _SamlLookup(
        status="ACTIVE",
        claim_mappings=(_claim_mapping(0, mapping_origin="application_user_name"),),
    )

    with caplog.at_level(logging.WARNING):
        edges = list(app_user.edges)

    eligible = next(e for e in edges if e.kind == ek.SAML_ELIGIBLE_FOR)
    assert eligible.properties.match_values == []
    reason = "okta_application_user_name_unavailable"
    assert eligible.properties.incomplete_reason == reason
    assert f"reason={reason} kind=Okta_User" in caplog.text


def test_a_user_username_name_id_gives_one_eligibility_value_and_no_claim_value():
    app_user = _application_user(app_status="ACTIVE")
    app_user._lookup = _SamlLookup(
        status="ACTIVE",
        claim_mappings=(
            _claim_mapping(
                0, mapping_origin="subject_name_id", expression="${user.userName}"
            ),
        ),
    )

    edges = list(app_user.edges)

    eligible = next(e for e in edges if e.kind == ek.SAML_ELIGIBLE_FOR)
    assert eligible.properties.match_values == ["alice.saml@example.test"]
    assert ek.SAML_HAS_CLAIM_VALUE not in [e.kind for e in edges]


def _grants(edges: list[dict]) -> list[str]:
    """Return the start IDs of the v0.4 group grants."""
    return [
        e["start"]["value"]
        for e in edges
        if e["kind"] == ek.SAML_ELIGIBLE_FOR
        and e["properties"].get("eligibility_subject_type") == "principal_set"
    ]


def test_shadow_provider_writes_one_grant_for_each_assigned_group(
    tmp_path: Path,
) -> None:
    app = _application()
    groups = {"assigned": ("00g-b", "00g-a"), "collected": ("00g-a", "00g-b")}

    _, edges = _convert(app, tmp_path, shadow=True, **groups)
    _, expanded = _convert(app, tmp_path, **groups)

    assert _grants(edges) == ["00G-A", "00G-B"]
    assert _grants(expanded) == []


def test_a_lookup_without_the_assignment_sets_marks_the_provider(
    tmp_path: Path,
) -> None:
    provider = _provider(_application(), tmp_path, assigned=("00g-a",))
    provider._lookup.client.execute("DROP TABLE okta.saml_group_assignment_sets")
    provider._extras = {"tenant": "T", "saml_group_eligibility_mode": "shadow"}

    assert provider.as_node.properties.omitted_facts == [
        "okta_set_grants_omitted_lookup_outdated"
    ]
    assert ek.SAML_ELIGIBLE_FOR not in [edge.kind for edge in provider.edges]


@pytest.mark.parametrize(
    ("code", "groups"),
    [
        (
            "okta_set_grants_omitted_missing_row",
            {"assigned": ("00g-a", "00g-b"), "collected": ("00g-a",)},
        ),
        (
            "okta_set_grants_omitted_over_limit",
            {"assigned": tuple(f"00g-{i}" for i in range(4097))},
        ),
    ],
)
def test_a_policy_that_cannot_be_written_whole_gives_no_grants(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    code: str,
    groups: dict[str, tuple[str, ...]],
) -> None:
    groups.setdefault("collected", groups["assigned"])
    with caplog.at_level(logging.WARNING):
        nodes, edges = _convert(_application(), tmp_path, shadow=True, **groups)

    assert _grants(edges) == []
    assert _provider_node(nodes)["omitted_facts"] == [code]
    assert f"reason={code} kind=Okta_Application id=0oa_saml" in caplog.text
    assert ek.SAML_IMPLEMENTS in [e["kind"] for e in edges]
