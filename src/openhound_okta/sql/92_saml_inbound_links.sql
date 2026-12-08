-- One row per user link of an inbound identity provider (GET /idps/{id}/users).
-- A link can be read twice in one collection. Identical rows give one row.
-- When the evidence of the rows disagrees, evidence_conflict is set and the
-- convert phase uses no value of the link. The externalId key of the API is
-- the external_id column, because dlt folds it to snake case when it loads.
CREATE OR REPLACE TABLE __SCHEMA__.saml_inbound_links AS
WITH rows AS (
    SELECT idp_id, id, external_id, idp_url,
           idp_subject_user_name_template,
           json_extract_string(profile, '$.email') AS email,
           json_extract_string(profile, '$.subjectNameId') AS subject_name_id,
           json_extract_string(profile, '$.subjectNameQualifier') AS subject_name_qualifier,
           json_extract_string(profile, '$.msObjectIdentifier') AS ms_object_identifier,
           coalesce(idp_type = 'SAML2' AND idp_protocol_type = 'SAML2'
                    AND (idp_status IS NULL OR idp_status = 'ACTIVE'), false) AS supports_direct
    FROM (
        SELECT * FROM __SCHEMA__.identity_provider_users
        UNION ALL BY NAME
        SELECT NULL::VARCHAR AS external_id, NULL::JSON AS profile, NULL::VARCHAR AS idp_url,
               NULL::VARCHAR AS idp_type, NULL::VARCHAR AS idp_protocol_type,
               NULL::VARCHAR AS idp_status, NULL::VARCHAR AS idp_subject_user_name_template
        WHERE false
    )
)
SELECT idp_id, id,
       min(external_id) AS external_id, min(email) AS email,
       min(subject_name_id) AS subject_name_id,
       min(subject_name_qualifier) AS subject_name_qualifier,
       min(ms_object_identifier) AS ms_object_identifier,
       min(idp_url) AS idp_url, min(idp_subject_user_name_template) AS idp_subject_user_name_template,
       bool_and(supports_direct) AS supports_direct,
       -- The evidence disagrees when the smallest and the largest tuple differ.
       -- The URL and the template decide how the convert phase reads the values.
       min((external_id, email, subject_name_id, subject_name_qualifier, ms_object_identifier,
            idp_url, idp_subject_user_name_template))
         IS DISTINCT FROM
       max((external_id, email, subject_name_id, subject_name_qualifier, ms_object_identifier,
            idp_url, idp_subject_user_name_template))
         AS evidence_conflict
FROM rows
GROUP BY idp_id, id;
