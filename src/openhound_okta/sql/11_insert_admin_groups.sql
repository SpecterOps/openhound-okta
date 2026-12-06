-- Groups Okta flags with hasAdminPrivilege in the collected group stats.
-- Roles are fetched per flagged group, so a failed fetch would otherwise leave
-- an admin group among the targets of group management edges.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT id, 'group' AS principal_type
FROM __SCHEMA__.groups
WHERE CAST(_embedded -> 'stats' -> 'hasAdminPrivilege' AS BOOLEAN)
