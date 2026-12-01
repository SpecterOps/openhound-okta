-- Groups bound to custom roles through resource sets.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT DISTINCT g.id, 'group' AS principal_type
FROM __SCHEMA__.groups g
JOIN __SCHEMA__.resource_set_role_assignments r ON r.assignee_id = g.id
