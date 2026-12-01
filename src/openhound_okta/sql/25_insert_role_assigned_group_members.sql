-- Members of groups with a collected active role assignment, so the exclusion
-- also survives a wrong or missing hasAdminPrivilege flag.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT DISTINCT u.id, 'user' AS principal_type
FROM __SCHEMA__.users u
JOIN __SCHEMA__.group_memberships m ON m.id = u.id
JOIN __SCHEMA__.group_role_assignments g ON g.source_id = m.group_id
WHERE g.status = 'ACTIVE' AND g.assignment_type = 'GROUP'
