-- Collect the assigned and mapped AWS Role evidence for each application user.
-- Convert reads this table by user ID. Incomplete group membership is marked per app.
CREATE OR REPLACE TABLE __SCHEMA__.aws_role_sources AS
WITH apps AS (
    SELECT id AS app_id FROM __SCHEMA__.aws_input_applications WHERE name = 'amazon_aws'
), assigned AS (
    SELECT DISTINCT ga.id AS app_id, ga.group_id,
        ga.assignment_profile::VARCHAR AS profile
    FROM __SCHEMA__.aws_input_group_assigned_apps ga JOIN apps ON apps.app_id = ga.id
), mapped AS (
    SELECT m.*, EXISTS (
        SELECT 1 FROM assigned a
        WHERE a.app_id = m.app_id AND a.group_id = m.group_id
    ) AS assigned
    FROM __SCHEMA__.aws_group_mapping m
), collected AS (
    SELECT DISTINCT id AS user_id, group_id FROM __SCHEMA__.aws_input_group_memberships
), reported AS (
    SELECT id AS group_id, count(*) AS copies,
        max(COALESCE(
            TRY_CAST(json_extract_string(_embedded, '$.stats.usersCount') AS BIGINT),
            TRY_CAST(json_extract_string(_embedded, '$.stats.users_count') AS BIGINT)
        )) AS reported
    FROM __SCHEMA__.aws_input_groups GROUP BY id
), proof AS (
    SELECT r.group_id, r.reported > 0 AS has_members,
        r.copies = 1 AND r.reported IS NOT NULL
            AND (r.reported = 0 OR COALESCE(c.members, 0) = r.reported)
            AS proven
    FROM reported r LEFT JOIN (
        SELECT group_id, count(*) AS members FROM collected GROUP BY group_id
    ) c USING (group_id)
), user_assigned AS (
    SELECT a.app_id, c.user_id,
        list({'group_id': a.group_id, 'profile': a.profile}
            ORDER BY a.group_id) AS assigned
    FROM assigned a
    JOIN proof p ON p.group_id = a.group_id AND p.proven AND p.has_members
    JOIN collected c ON c.group_id = a.group_id
    GROUP BY a.app_id, c.user_id
), user_mapped AS (
    SELECT m.app_id, c.user_id,
        list({'group_id': m.group_id, 'value': m.value, 'reason': m.reason,
            'assigned': m.assigned} ORDER BY m.group_id) AS mapped
    FROM mapped m
    JOIN proof p ON p.group_id = m.group_id AND p.proven AND p.has_members
    JOIN collected c ON c.group_id = m.group_id
    GROUP BY m.app_id, c.user_id
), assigned_unproven AS (
    SELECT DISTINCT a.app_id FROM assigned a
    LEFT JOIN proof p ON p.group_id = a.group_id
    WHERE NOT COALESCE(p.proven, FALSE)
), mapped_unproven AS (
    SELECT DISTINCT m.app_id FROM mapped m
    JOIN proof p ON p.group_id = m.group_id WHERE NOT p.proven
)
SELECT u.app_id, u.user_id, ua.assigned, um.mapped,
    u.app_id IN (SELECT app_id FROM assigned_unproven) AS assigned_unproven,
    u.app_id IN (SELECT app_id FROM mapped_unproven) AS mapped_unproven,
    plans.reason AS mapping_reason
FROM (
    SELECT DISTINCT au.app_id, au.id AS user_id
    FROM __SCHEMA__.aws_input_application_users au JOIN apps ON apps.app_id = au.app_id
) u
LEFT JOIN user_assigned ua USING (app_id, user_id)
LEFT JOIN user_mapped um USING (app_id, user_id)
LEFT JOIN __SCHEMA__.aws_group_mapping_plans plans ON plans.app_id = u.app_id;
