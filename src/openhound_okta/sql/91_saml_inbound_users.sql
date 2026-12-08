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
-- The rows of a value agree when min and max are equal and either all or none
-- of them are NULL. This needs no hash table for each user, as a DISTINCT does.
SELECT id,
       CASE WHEN min(status) IS NOT DISTINCT FROM max(status)
                 AND count(status) IN (0, count(*))
            THEN min(status) END AS status,
       CASE WHEN min(login) IS NOT DISTINCT FROM max(login)
                 AND count(login) IN (0, count(*))
            THEN min(login) END AS login,
       NOT (min(login) IS NOT DISTINCT FROM max(login)
            AND count(login) IN (0, count(*))) AS login_conflict
FROM rows
GROUP BY id;
