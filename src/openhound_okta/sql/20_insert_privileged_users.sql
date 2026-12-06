-- Okta's own inventory of users with admin privileges.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT id, 'user' AS principal_type
FROM __SCHEMA__.privileged_users
