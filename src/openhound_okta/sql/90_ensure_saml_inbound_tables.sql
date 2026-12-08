-- A resource that yielded no rows leaves no table. Create the inbound SAML
-- tables that may be empty, so that the next files and the convert phase read
-- them without a check. The route view adds the columns that dlt leaves out
-- when no row has a value. It does not change the collected tables.
CREATE TABLE IF NOT EXISTS __SCHEMA__.identity_provider_users (id VARCHAR, idp_id VARCHAR);
CREATE TABLE IF NOT EXISTS __SCHEMA__.saml_trusted_issuers (id VARCHAR, entity_id VARCHAR);
CREATE TABLE IF NOT EXISTS __SCHEMA__.saml_account_resolution_rules (id VARCHAR, expression VARCHAR);
CREATE TABLE IF NOT EXISTS __SCHEMA__.saml_sp_assertion_consumer_services (id VARCHAR, app_id VARCHAR, acs_url VARCHAR, sp_entity_id VARCHAR);

CREATE OR REPLACE VIEW __SCHEMA__.saml_inbound_routes AS
SELECT id, app_id, acs_url, sp_entity_id, binding, "index", is_default, route_source
FROM (
    SELECT * FROM __SCHEMA__.saml_sp_assertion_consumer_services
    UNION ALL BY NAME
    SELECT NULL::VARCHAR AS binding, NULL::BIGINT AS "index", NULL::BOOLEAN AS is_default,
           NULL::VARCHAR AS route_source WHERE false
);
