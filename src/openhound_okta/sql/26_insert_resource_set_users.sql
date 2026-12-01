-- Users bound to custom roles through resource sets. Binding assignees carry
-- no type, so they are classified by joining to the collected users.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT DISTINCT u.id, 'user' AS principal_type
FROM __SCHEMA__.users u
JOIN __SCHEMA__.resource_set_role_assignments r ON r.assignee_id = u.id
