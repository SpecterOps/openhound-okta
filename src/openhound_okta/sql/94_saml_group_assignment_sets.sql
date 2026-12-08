-- The groups assigned to each application, and how many have no collected group
-- row. The v0.4 shadow grants need the whole set of an application.
CREATE OR REPLACE TABLE __SCHEMA__.saml_group_assignment_sets AS
SELECT
    assignment.id AS app_id,
    list(DISTINCT assignment.group_id ORDER BY assignment.group_id) AS group_ids,
    count(DISTINCT assignment.group_id) FILTER (WHERE grp.id IS NULL) AS missing_group_count
FROM __SCHEMA__.group_assigned_apps AS assignment
LEFT JOIN (SELECT DISTINCT id FROM __SCHEMA__.groups) AS grp
    ON grp.id = assignment.group_id
GROUP BY assignment.id;
CREATE INDEX saml_group_assignment_sets_app_idx
    ON __SCHEMA__.saml_group_assignment_sets (app_id);
