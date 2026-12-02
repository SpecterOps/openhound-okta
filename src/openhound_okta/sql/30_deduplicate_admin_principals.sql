-- The 2x files intentionally insert the same principal from several sources,
-- for example a user from privileged_users and again from group_memberships.
-- Reduce the table to one row per principal.
CREATE OR REPLACE TABLE __SCHEMA__.principals_with_admin_roles AS
SELECT DISTINCT id, principal_type
FROM __SCHEMA__.principals_with_admin_roles
