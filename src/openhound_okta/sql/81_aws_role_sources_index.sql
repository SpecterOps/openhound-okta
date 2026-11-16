-- Index the user ID used by convert to look up AWS Role evidence.
-- A user has only a few application rows. A combined filter scans the table.
CREATE INDEX aws_role_sources_idx ON __SCHEMA__.aws_role_sources(user_id);
