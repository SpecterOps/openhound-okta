-- Ensure empty AWS input tables exist when a resource yields no rows.
-- Project optional columns as NULL without changing collected source tables.
-- The group mapping step and AWS Role materialization use these views.
CREATE TABLE IF NOT EXISTS __SCHEMA__.applications (id VARCHAR, name VARCHAR, settings JSON);
CREATE TABLE IF NOT EXISTS __SCHEMA__.application_users (id VARCHAR, app_id VARCHAR);
CREATE TABLE IF NOT EXISTS __SCHEMA__.groups (id VARCHAR, profile JSON, type VARCHAR, source JSON, _embedded JSON);
CREATE TABLE IF NOT EXISTS __SCHEMA__.group_memberships (id VARCHAR, group_id VARCHAR);
CREATE TABLE IF NOT EXISTS __SCHEMA__.group_assigned_apps (id VARCHAR, group_id VARCHAR, assignment_profile JSON);

CREATE OR REPLACE VIEW __SCHEMA__.aws_input_applications AS
SELECT id, name, settings
FROM (
    SELECT * FROM __SCHEMA__.applications
    UNION ALL BY NAME
    SELECT NULL::VARCHAR AS id, NULL::VARCHAR AS name, NULL::JSON AS settings WHERE false
);

CREATE OR REPLACE VIEW __SCHEMA__.aws_input_application_users AS
SELECT id, app_id
FROM (
    SELECT * FROM __SCHEMA__.application_users
    UNION ALL BY NAME
    SELECT NULL::VARCHAR AS id, NULL::VARCHAR AS app_id WHERE false
);

CREATE OR REPLACE VIEW __SCHEMA__.aws_input_groups AS
SELECT id, profile, type, source, _embedded
FROM (
    SELECT * FROM __SCHEMA__.groups
    UNION ALL BY NAME
    SELECT NULL::VARCHAR AS id, NULL::JSON AS profile, NULL::VARCHAR AS type, NULL::JSON AS source, NULL::JSON AS _embedded WHERE false
);

CREATE OR REPLACE VIEW __SCHEMA__.aws_input_group_memberships AS
SELECT id, group_id
FROM (
    SELECT * FROM __SCHEMA__.group_memberships
    UNION ALL BY NAME
    SELECT NULL::VARCHAR AS id, NULL::VARCHAR AS group_id WHERE false
);

CREATE OR REPLACE VIEW __SCHEMA__.aws_input_group_assigned_apps AS
SELECT id, group_id, assignment_profile
FROM (
    SELECT * FROM __SCHEMA__.group_assigned_apps
    UNION ALL BY NAME
    SELECT NULL::VARCHAR AS id, NULL::VARCHAR AS group_id, NULL::JSON AS assignment_profile WHERE false
);
