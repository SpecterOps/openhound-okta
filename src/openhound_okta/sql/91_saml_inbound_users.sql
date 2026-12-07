-- One row per Okta user for the inbound SAML account step. A collection can
-- hold two rows of one user, because the user list is read over a long time
-- and a user can change in between. Rows that agree give one row. When the
-- login rows disagree, the login is left out and login_conflict is set.
-- When the status rows disagree, the status is left out. A NULL counts as a
-- value, so a row without a login disagrees with a row that has one.
CREATE OR REPLACE TABLE __SCHEMA__.saml_inbound_users AS
WITH rows AS (
    SELECT id, status, json_extract_string(profile, '$.login') AS login
    FROM (
        SELECT * FROM __SCHEMA__.users
        UNION ALL BY NAME
        SELECT NULL::VARCHAR AS status, NULL::JSON AS profile WHERE false
    )
)
SELECT id,
       CASE WHEN count(DISTINCT status) + max((status IS NULL)::INT) = 1
            THEN min(status) END AS status,
       CASE WHEN count(DISTINCT login) + max((login IS NULL)::INT) = 1
            THEN min(login) END AS login,
       count(DISTINCT login) + max((login IS NULL)::INT) > 1 AS login_conflict
FROM rows
GROUP BY id;
