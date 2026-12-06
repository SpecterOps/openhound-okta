-- Bound parameters are $app_id and $reason, which store one application's outcome.
-- This is one of the collector's first parameterized SQL files. transforms() normally
-- runs static files. Maintainer feedback on a better way to bind parameters is welcome.
INSERT INTO __SCHEMA__.aws_group_mapping_plans VALUES ($app_id, $reason);
