-- Bound parameters are $part, $full, $captures and $end_anchored.
-- Each application supplies its own pattern, so one rejection affects only that app.
-- This is the collector's first parameterized SQL file. transforms() normally
-- runs static files. Maintainer feedback on a better way to bind parameters is welcome.
WITH named AS (
    SELECT g.id, json_extract_string(g.profile, '$.name') AS name,
        g.type, a.name AS source_app
    FROM __SCHEMA__.aws_input_groups g
    LEFT JOIN __SCHEMA__.aws_input_applications a
        ON a.id = json_extract_string(g.source, '$.id')
), tested AS (
    SELECT *,
        -- RE2 (DuckDB) and Java (Okta) differ on these case and anchor rules.
        contains(name, chr(8490)) OR contains(name, chr(383))
            OR ($end_anchored AND right(name, 1) IN (
                chr(10), chr(13), chr(133), chr(8232), chr(8233)
            )) AS unprovable,
        CASE WHEN regexp_matches(name, $part, '')
            THEN regexp_extract(name, $part, $captures, '') END AS part_sensitive,
        CASE WHEN regexp_matches(name, $full, '')
            THEN regexp_extract(name, $full, $captures, '') END AS full_sensitive,
        CASE WHEN regexp_matches(name, $part, 'i')
            THEN regexp_extract(name, $part, $captures, 'i') END AS part_insensitive,
        CASE WHEN regexp_matches(name, $full, 'i')
            THEN regexp_extract(name, $full, $captures, 'i') END AS full_insensitive
    FROM named WHERE name <> ''
)
SELECT id, name, type, source_app, unprovable,
    part_sensitive, full_sensitive, part_insensitive, full_insensitive
FROM tested
WHERE unprovable OR part_sensitive IS NOT NULL OR full_sensitive IS NOT NULL
    OR part_insensitive IS NOT NULL OR full_insensitive IS NOT NULL;
