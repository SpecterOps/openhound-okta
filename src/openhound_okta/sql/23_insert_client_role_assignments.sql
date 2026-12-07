-- Applications with an active admin role. Only super admins can manage such an
-- application, so it must not be a target of application management edges.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT source_id AS id, 'client' AS principal_type
FROM __SCHEMA__.client_role_assignments
WHERE status = 'ACTIVE' AND assignment_type = 'CLIENT'
