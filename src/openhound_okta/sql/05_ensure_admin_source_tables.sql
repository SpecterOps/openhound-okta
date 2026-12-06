-- A resource that yielded no rows leaves no table. Create the admin source
-- tables that may legitimately be empty, so the inserts below and the convert
-- phase lookups can read them unconditionally. Each placeholder carries only
-- the columns those readers use.
CREATE TABLE IF NOT EXISTS __SCHEMA__.privileged_users (
    id VARCHAR
);
CREATE TABLE IF NOT EXISTS __SCHEMA__.user_role_assignments (
    id VARCHAR,
    source_id VARCHAR,
    status VARCHAR,
    assignment_type VARCHAR
);
CREATE TABLE IF NOT EXISTS __SCHEMA__.group_role_assignments (
    id VARCHAR,
    source_id VARCHAR,
    status VARCHAR,
    assignment_type VARCHAR
);
CREATE TABLE IF NOT EXISTS __SCHEMA__.client_role_assignments (
    id VARCHAR,
    source_id VARCHAR,
    status VARCHAR,
    assignment_type VARCHAR
);
CREATE TABLE IF NOT EXISTS __SCHEMA__.group_memberships (
    id VARCHAR,
    group_id VARCHAR,
    group_has_admin_privilege BOOLEAN
);
CREATE TABLE IF NOT EXISTS __SCHEMA__.resource_set_role_assignments (
    id VARCHAR,
    resource_set_id VARCHAR,
    assignee_id VARCHAR
);
