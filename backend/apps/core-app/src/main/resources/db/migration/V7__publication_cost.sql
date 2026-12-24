-- Cost of publication (R-1). The rules of V5 and V6 are unchanged; only how they are evaluated is.
--
-- Applied by identivyr_migrator acting as identivyr_owner, like V1 to V6, which are unchanged.
--
-- 1. Partition names. V5 checks every row against one regular expression with counted repetitions
--    ({0,61}, {0,62}), which is expensive to match, whatever the kind of partition. The kind is now read
--    first, only its own rule is evaluated, and lengths are compared as lengths. The same names are
--    accepted and refused (PublicationCostMigrationIT compares both expressions).
-- 2. "Only a published run publishes", for source_object and source_relationship. V6 reads the row through
--    to_jsonb, three times for each row, at commit, where statement_timeout does not apply. The columns are now
--    read directly, and a run named twice by a row is looked up once. V6's function stays for
--    source_object_version and observation_coverage.
--
-- Replacing a constraint validates the existing rows, once, under an exclusive lock on its table: the
-- migration runs with the core stopped, like every migration. No stored row is changed.

ALTER TABLE observation_coverage DROP CONSTRAINT observation_coverage_partition_ck;
ALTER TABLE observation_coverage ADD CONSTRAINT observation_coverage_partition_ck CHECK (
    partition IS NULL OR CASE split_part(partition, ':', 1)
        WHEN 'source' THEN partition = 'source'
        WHEN 'cluster' THEN partition = 'cluster'
        WHEN 'namespace' THEN length(partition) <= 73 AND partition ~ '^namespace:[a-z0-9]([-a-z0-9]*[a-z0-9])?$'
        WHEN 'database' THEN length(partition) <= 72 AND partition ~ '^database:[a-z_][a-z0-9_]*$'
        WHEN 'schema' THEN partition ~ '^schema:[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$'
            AND length(split_part(substr(partition, 8), '.', 1)) <= 63
            AND length(split_part(substr(partition, 8), '.', 2)) <= 63
        WHEN 'subtree' THEN partition ~ '^subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15}$'
        ELSE false
    END);

ALTER TABLE object_observation DROP CONSTRAINT object_observation_partition_ck;
ALTER TABLE object_observation ADD CONSTRAINT object_observation_partition_ck CHECK (
    partition IS NULL OR CASE split_part(partition, ':', 1)
        WHEN 'source' THEN partition = 'source'
        WHEN 'cluster' THEN partition = 'cluster'
        WHEN 'namespace' THEN length(partition) <= 73 AND partition ~ '^namespace:[a-z0-9]([-a-z0-9]*[a-z0-9])?$'
        WHEN 'database' THEN length(partition) <= 72 AND partition ~ '^database:[a-z_][a-z0-9_]*$'
        WHEN 'schema' THEN partition ~ '^schema:[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$'
            AND length(split_part(substr(partition, 8), '.', 1)) <= 63
            AND length(split_part(substr(partition, 8), '.', 2)) <= 63
        WHEN 'subtree' THEN partition ~ '^subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15}$'
        ELSE false
    END);

ALTER TABLE relationship_observation DROP CONSTRAINT relationship_observation_partition_ck;
ALTER TABLE relationship_observation ADD CONSTRAINT relationship_observation_partition_ck CHECK (
    partition IS NULL OR CASE split_part(partition, ':', 1)
        WHEN 'source' THEN partition = 'source'
        WHEN 'cluster' THEN partition = 'cluster'
        WHEN 'namespace' THEN length(partition) <= 73 AND partition ~ '^namespace:[a-z0-9]([-a-z0-9]*[a-z0-9])?$'
        WHEN 'database' THEN length(partition) <= 72 AND partition ~ '^database:[a-z_][a-z0-9_]*$'
        WHEN 'schema' THEN partition ~ '^schema:[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$'
            AND length(split_part(substr(partition, 8), '.', 1)) <= 63
            AND length(split_part(substr(partition, 8), '.', 2)) <= 63
        WHEN 'subtree' THEN partition ~ '^subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15}$'
        ELSE false
    END);

ALTER TABLE source_object DROP CONSTRAINT source_object_partition_ck;
ALTER TABLE source_object ADD CONSTRAINT source_object_partition_ck CHECK (
    partition IS NULL OR CASE split_part(partition, ':', 1)
        WHEN 'source' THEN partition = 'source'
        WHEN 'cluster' THEN partition = 'cluster'
        WHEN 'namespace' THEN length(partition) <= 73 AND partition ~ '^namespace:[a-z0-9]([-a-z0-9]*[a-z0-9])?$'
        WHEN 'database' THEN length(partition) <= 72 AND partition ~ '^database:[a-z_][a-z0-9_]*$'
        WHEN 'schema' THEN partition ~ '^schema:[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$'
            AND length(split_part(substr(partition, 8), '.', 1)) <= 63
            AND length(split_part(substr(partition, 8), '.', 2)) <= 63
        WHEN 'subtree' THEN partition ~ '^subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15}$'
        ELSE false
    END);

ALTER TABLE source_relationship DROP CONSTRAINT source_relationship_partition_ck;
ALTER TABLE source_relationship ADD CONSTRAINT source_relationship_partition_ck CHECK (
    partition IS NULL OR CASE split_part(partition, ':', 1)
        WHEN 'source' THEN partition = 'source'
        WHEN 'cluster' THEN partition = 'cluster'
        WHEN 'namespace' THEN length(partition) <= 73 AND partition ~ '^namespace:[a-z0-9]([-a-z0-9]*[a-z0-9])?$'
        WHEN 'database' THEN length(partition) <= 72 AND partition ~ '^database:[a-z_][a-z0-9_]*$'
        WHEN 'schema' THEN partition ~ '^schema:[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$'
            AND length(split_part(substr(partition, 8), '.', 1)) <= 63
            AND length(split_part(substr(partition, 8), '.', 2)) <= 63
        WHEN 'subtree' THEN partition ~ '^subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15}$'
        ELSE false
    END);

-- NEW is the row as it was when the event was queued. Every state of a row written by the transaction has its
-- own event, so every run a row ever named is checked, as in V6. A run that does not exist is not published.
CREATE FUNCTION observation_item_published_by_published_run() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM identivyr.observation_run r WHERE r.run_id = NEW.last_run_id AND r.status = 'PUBLISHED')
        OR (NEW.presence_run_id IS DISTINCT FROM NEW.last_run_id AND NOT EXISTS (
            SELECT 1 FROM identivyr.observation_run r WHERE r.run_id = NEW.presence_run_id AND r.status = 'PUBLISHED'))
        OR (TG_OP = 'INSERT' AND NEW.first_run_id IS DISTINCT FROM NEW.last_run_id AND NOT EXISTS (
            SELECT 1 FROM identivyr.observation_run r WHERE r.run_id = NEW.first_run_id AND r.status = 'PUBLISHED')) THEN
        RAISE EXCEPTION 'only a published run publishes (%)', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION observation_item_published_by_published_run() FROM PUBLIC;

DROP TRIGGER source_object_published_by_published_run ON source_object;
CREATE CONSTRAINT TRIGGER source_object_published_by_published_run AFTER INSERT OR UPDATE ON source_object
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION observation_item_published_by_published_run();
DROP TRIGGER source_relationship_published_by_published_run ON source_relationship;
CREATE CONSTRAINT TRIGGER source_relationship_published_by_published_run AFTER INSERT OR UPDATE ON source_relationship
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION observation_item_published_by_published_run();
