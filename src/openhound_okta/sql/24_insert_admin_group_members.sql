-- Members of groups Okta flags with hasAdminPrivilege, resolved from the
-- membership data so an inherited admin is excluded even when the privileged
-- user inventory omits or truncates them.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT DISTINCT id, 'user' AS principal_type
FROM __SCHEMA__.group_memberships
WHERE group_has_admin_privilege
