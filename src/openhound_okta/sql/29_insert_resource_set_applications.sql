-- Applications bound to custom roles through resource sets. API service
-- integrations can also be bound but are not classified, since non_admin_apps
-- only covers applications.
INSERT INTO __SCHEMA__.principals_with_admin_roles
SELECT DISTINCT a.id, 'client' AS principal_type
FROM __SCHEMA__.applications a
JOIN __SCHEMA__.resource_set_role_assignments r ON r.assignee_id = a.id
