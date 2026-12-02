-- Staging table of every principal that holds an admin role. Only super admins
-- can manage such principals, so the non_admin_* tables are derived from it.
CREATE OR REPLACE TABLE __SCHEMA__.principals_with_admin_roles (
    id VARCHAR,
    principal_type VARCHAR
)
