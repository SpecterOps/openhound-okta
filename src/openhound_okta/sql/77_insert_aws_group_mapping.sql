-- Bound parameters are $app_id, $group_id, $value and $reason for one group result.
-- This is one of the collector's first parameterized SQL files. transforms() normally
-- runs static files. Maintainer feedback on a better way to bind parameters is welcome.
INSERT INTO __SCHEMA__.aws_group_mapping VALUES ($app_id, $group_id, $value, $reason);
