-- Users without any admin role. Admins below super admin can reset passwords
-- and MFA factors only for these users, so the convert phase creates user
-- management edges only to users in this table.
CREATE OR REPLACE TABLE __SCHEMA__.non_admin_users AS
SELECT id FROM __SCHEMA__.users
WHERE id NOT IN (
    SELECT id FROM __SCHEMA__.principals_with_admin_roles
    WHERE principal_type = 'user'
)
