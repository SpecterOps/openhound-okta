-- Members of groups bound to custom roles through resource sets.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT DISTINCT u.id, 'user' AS principal_type
FROM __SCHEMA__.users u
JOIN __SCHEMA__.group_memberships m ON m.id = u.id
JOIN __SCHEMA__.resource_set_role_assignments r ON r.assignee_id = m.group_id
