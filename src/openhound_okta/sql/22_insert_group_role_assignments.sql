-- Groups with an active admin role. Only super admins can change the membership
-- of such a group, so it must not be a target of group management edges.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT source_id AS id, 'group' AS principal_type
FROM __SCHEMA__.group_role_assignments
WHERE status = 'ACTIVE' AND assignment_type = 'GROUP'
