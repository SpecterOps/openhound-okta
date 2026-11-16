-- Stage each matching group's value or reason for AWS Role materialization.
CREATE OR REPLACE TABLE __SCHEMA__.aws_group_mapping (
    app_id VARCHAR,
    group_id VARCHAR,
    value VARCHAR,
    reason VARCHAR
);
