-- Stage the outcome of group mapping for each application for AWS Role materialization.
CREATE OR REPLACE TABLE __SCHEMA__.aws_group_mapping_plans (
    app_id VARCHAR,
    reason VARCHAR
);
