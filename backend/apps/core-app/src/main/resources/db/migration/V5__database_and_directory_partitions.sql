-- Partitions of databases and directories (M1.3). Decisions: ADR-040.
--
-- Applied by identivyr_migrator acting as identivyr_owner, like V1 to V4, which are unchanged.
--
-- V3 limited partition names to the kinds M1.2 knew (source, cluster, namespace:<label>). M1.3 adds
-- three kinds, each named explicitly and in one canonical form (io.identivyr.observation.Partition,
-- whose pattern this mirrors exactly):
--
--   database:<identifier>                PostgreSQL: the database-local objects outside any schema
--                                        partition (schemas, default privileges) of one database
--   schema:<identifier>.<identifier>     PostgreSQL: the objects of one schema of one database
--   subtree:<rdn>(,<rdn>){0,15}          a directory subtree, base included; rdn = (dc|ou|cn)=value,
--                                        lower case, values of letters, digits, space, hyphen and
--                                        underscore, no space next to a separator
--
-- The constraints are replaced, not relaxed in kind: every name the V3 constraints accepted is still
-- accepted, nothing else is, and rows keep the meaning they had. No row is changed.

ALTER TABLE observation_coverage DROP CONSTRAINT observation_coverage_partition_ck;
ALTER TABLE observation_coverage ADD CONSTRAINT observation_coverage_partition_ck CHECK (
    partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?|database:[a-z_][a-z0-9_]{0,62}|schema:[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}|subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15})$');

ALTER TABLE object_observation DROP CONSTRAINT object_observation_partition_ck;
ALTER TABLE object_observation ADD CONSTRAINT object_observation_partition_ck CHECK (
    partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?|database:[a-z_][a-z0-9_]{0,62}|schema:[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}|subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15})$');

ALTER TABLE relationship_observation DROP CONSTRAINT relationship_observation_partition_ck;
ALTER TABLE relationship_observation ADD CONSTRAINT relationship_observation_partition_ck CHECK (
    partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?|database:[a-z_][a-z0-9_]{0,62}|schema:[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}|subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15})$');

ALTER TABLE source_object DROP CONSTRAINT source_object_partition_ck;
ALTER TABLE source_object ADD CONSTRAINT source_object_partition_ck CHECK (
    partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?|database:[a-z_][a-z0-9_]{0,62}|schema:[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}|subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15})$');

ALTER TABLE source_relationship DROP CONSTRAINT source_relationship_partition_ck;
ALTER TABLE source_relationship ADD CONSTRAINT source_relationship_partition_ck CHECK (
    partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?|database:[a-z_][a-z0-9_]{0,62}|schema:[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}|subtree:(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?(,(dc|ou|cn)=[a-z0-9]([a-z0-9 _-]{0,62}[a-z0-9])?){0,15})$');
