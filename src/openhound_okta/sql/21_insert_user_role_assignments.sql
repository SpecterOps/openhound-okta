-- Users with an active role assigned directly to them. This intentionally
-- inserts users that 20_insert_privileged_users.sql already added: roles are
-- only collected for users on that list, so no new users can appear here. The
-- duplicates are removed by 30_deduplicate_admin_principals.sql.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT source_id AS id, 'user' AS principal_type
FROM __SCHEMA__.user_role_assignments
WHERE status = 'ACTIVE' AND assignment_type = 'USER'
