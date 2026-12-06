import duckdb
import pytest

from openhound.core.convert import Converter

from openhound_okta import main
from openhound_okta import source as okta_source
from openhound_okta.models.saml import log_inbound_warning


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (
            {
                "sources.okta.credentials.base_url": "https://preview2.example",
                "sources.source.okta.credentials.base_url": "https://legacy.example",
            },
            "preview2.example",
        ),
        (
            {"sources.source.okta.credentials.base_url": "https://legacy.example"},
            "legacy.example",
        ),
        (
            {"sources.okta.credentials.base_url": "https://MIXED.Example:443"},
            "mixed.example",
        ),
    ],
)
def test_tenant_domain_supports_canonical_and_legacy_config(
    monkeypatch, values, expected
):
    monkeypatch.setattr(main.dlt.secrets, "get", values.get)

    assert main._tenant_domain_from_config() == expected


def test_tenant_domain_rejects_missing_config(monkeypatch):
    monkeypatch.setattr(main.dlt.secrets, "get", lambda _key: None)

    with pytest.raises(ValueError, match="must be configured"):
        main._tenant_domain_from_config()


@pytest.mark.parametrize(
    "base_url",
    [
        "preview.example",
        "https:///missing-host",
        "https://[invalid",
        "https://preview.example:not-a-port",
        "https://preview.example:65536",
    ],
)
def test_tenant_domain_rejects_urls_without_scheme_or_hostname(monkeypatch, base_url):
    monkeypatch.setattr(
        main.dlt.secrets,
        "get",
        lambda _key: base_url,
    )

    with pytest.raises(ValueError, match="URL scheme and hostname"):
        main._tenant_domain_from_config()


def test_tenant_domain_rejects_plain_http(monkeypatch):
    monkeypatch.setattr(main.dlt.secrets, "get", lambda _key: "http://preview.example")

    with pytest.raises(ValueError, match="https"):
        main._tenant_domain_from_config()


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (
            {
                "sources.okta.saml_group_eligibility_mode": "shadow",
                "sources.source.okta.saml_group_eligibility_mode": "expanded",
            },
            "shadow",
        ),
        (
            {"sources.source.okta.saml_group_eligibility_mode": "shadow"},
            "shadow",
        ),
        ({}, "expanded"),
    ],
)
def test_saml_group_eligibility_mode_supports_canonical_and_legacy_config(
    monkeypatch, values, expected
):
    monkeypatch.setattr(main.dlt.config, "get", values.get)

    assert main._saml_group_eligibility_mode_from_config() == expected


def test_saml_group_eligibility_mode_rejects_unknown_config(monkeypatch):
    monkeypatch.setattr(
        main.dlt.config,
        "get",
        {"sources.okta.saml_group_eligibility_mode": "authoritative"}.get,
    )

    with pytest.raises(ValueError, match="expanded or shadow"):
        main._saml_group_eligibility_mode_from_config()


def test_saved_external_id_alias_honors_explicit_null():
    row = {"external_id": "cached-id", "externalId": None}
    assert main._saved_link_alias(row) == {"external_id": None}
    assert row["external_id"] == "cached-id"


def test_convert_summarizes_each_run_and_preserves_failures(
    monkeypatch, tmp_path, caplog
):
    lookup_file = tmp_path / "lookup.duckdb"
    duckdb.connect(str(lookup_file)).close()
    monkeypatch.setattr(main, "_tenant_domain_from_config", lambda: "example.test")
    monkeypatch.setattr(
        main, "_saml_group_eligibility_mode_from_config", lambda: "expanded"
    )
    monkeypatch.setattr(okta_source, "source", lambda: object())
    attempts = 0

    def converter_run(self, source_object, graph_resources, extra_context):
        nonlocal attempts
        attempts += 1
        kind = "blank_issuer" if attempts == 1 else "missing_identity_provider_policy"
        log_inbound_warning(self.lookup, kind, "0oa-native", "a fact was omitted")
        if attempts == 2:
            raise ValueError("conversion stopped")
        return "converted"

    monkeypatch.setattr(Converter, "run", converter_run)
    assert (
        main.app.converter(tmp_path, tmp_path, lookup_file=lookup_file) == "converted"
    )
    with pytest.raises(ValueError, match="conversion stopped"):
        main.app.converter(tmp_path, tmp_path, lookup_file=lookup_file)

    summaries = [
        record.getMessage()
        for record in caplog.records
        if record.getMessage().startswith("Inbound SAML warning summary:")
    ]
    assert summaries == [
        "Inbound SAML warning summary: {'blank_issuer': 1}",
        "Inbound SAML warning summary: {'missing_identity_provider_policy': 1}",
    ]
