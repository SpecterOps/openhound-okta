-- Read native AWS Account Federation settings for the group mapping planner.
SELECT id, json_extract(settings, '$.app')::VARCHAR
FROM __SCHEMA__.aws_input_applications
WHERE name = 'amazon_aws';
