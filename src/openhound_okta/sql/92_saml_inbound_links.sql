-- One row per user link of an inbound identity provider (GET /idps/{id}/users).
-- A link can be read twice in one collection. Identical rows give one row.
-- When the evidence of the rows disagrees, evidence_conflict is set and the
-- convert phase uses no value of the link. The externalId key of the API is
-- the external_id column, because dlt folds it to snake case when it loads.
--
-- Almost every link has one row. Such a row passes through with no grouping,
-- so its values are not held in memory. Only the links that have more than
-- one row are grouped and compared. Grouping all rows held every link in
-- memory: about twice the memory at 2,500,000 links.
CREATE OR REPLACE TABLE __SCHEMA__.saml_inbound_links AS
WITH source AS NOT MATERIALIZED (
    SELECT * FROM __SCHEMA__.identity_provider_users
    UNION ALL BY NAME
    SELECT NULL::VARCHAR AS external_id, NULL::JSON AS profile, NULL::VARCHAR AS idp_url,
           NULL::VARCHAR AS idp_type, NULL::VARCHAR AS idp_protocol_type,
           NULL::VARCHAR AS idp_status, NULL::VARCHAR AS idp_subject_user_name_template
    WHERE false
),
rows AS NOT MATERIALIZED (
    -- The evidence is every value that the convert phase reads from a link. It
    -- is one struct, so a value cannot be read without being compared.
    SELECT idp_id, id,
           {'external_id': external_id,
            'email': json_extract_string(profile, '$.email'),
            'subject_name_id': json_extract_string(profile, '$.subjectNameId'),
            'subject_name_qualifier': json_extract_string(profile, '$.subjectNameQualifier'),
            'ms_object_identifier': json_extract_string(profile, '$.msObjectIdentifier'),
            'idp_url': idp_url,
            'idp_subject_user_name_template': idp_subject_user_name_template} AS evidence,
           coalesce(idp_type = 'SAML2' AND idp_protocol_type = 'SAML2'
                    AND (idp_status IS NULL OR idp_status = 'ACTIVE'), false) AS supports_direct
    FROM source
),
repeated AS (
    SELECT idp_id, id FROM source GROUP BY idp_id, id HAVING count(*) > 1
)
SELECT idp_id, id, unnest(evidence), supports_direct, false AS evidence_conflict
FROM rows ANTI JOIN repeated USING (idp_id, id)
UNION ALL
-- The columns are the fields of the smallest evidence. The evidence disagrees
-- when the smallest and the largest differ. Rows that disagree on whether the
-- link supports direct evidence are a conflict too. The link then stays in
-- use, so that the convert phase marks the conflict and does not drop the link
-- as one that never supported direct evidence.
SELECT idp_id, id, unnest(min(evidence)),
       bool_or(supports_direct) AS supports_direct,
       min(evidence) IS DISTINCT FROM max(evidence)
         OR bool_or(supports_direct) <> bool_and(supports_direct) AS evidence_conflict
FROM rows SEMI JOIN repeated USING (idp_id, id)
GROUP BY idp_id, id;
