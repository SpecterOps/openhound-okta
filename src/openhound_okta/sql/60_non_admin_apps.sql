-- Applications without any admin role. Admins below super admin can manage
-- only these applications, so the convert phase creates application management
-- edges only to applications in this table.
CREATE OR REPLACE TABLE __SCHEMA__.non_admin_apps AS
SELECT id FROM __SCHEMA__.applications
WHERE id NOT IN (
    SELECT id FROM __SCHEMA__.principals_with_admin_roles
    WHERE principal_type = 'client'
)
