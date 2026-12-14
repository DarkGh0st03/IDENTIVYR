-- Coverage boundaries and connector authorization (M1.2). Decisions: ADR-037 (amended), ADR-039.
--
-- Applied by identivyr_migrator acting as identivyr_owner, like V1 and V2, which are unchanged.
--
-- Adds, without rewriting any stored observation:
--   * to every run: its canonical coverage boundary (source, partitions and their types, filters) and
--     the boundary's SHA-256, the capabilities the connector claimed, and the source identity it
--     observed (Kubernetes: the kube-system namespace UID). Runs recorded before V3 keep NULL: they
--     have no boundary, so they are equivalent to no run and never justify a negative observation.
--   * to every coverage entry: its partition and its consistency class (per entry since M1.2).
--     Entries recorded before V3 keep NULL in both.
--   * to every observation and published object or relationship: the partition it was observed in.
--     Rows recorded before V3 keep NULL: a published row with no partition is never marked "not
--     observed" until a V3 run observes it again.

-- --- Runs ----------------------------------------------------------------------------------------

ALTER TABLE observation_run
    ADD COLUMN boundary        jsonb,
    ADD COLUMN boundary_digest bytea,
    ADD COLUMN capabilities    jsonb,
    ADD COLUMN source_identity text;

ALTER TABLE observation_run
    ADD CONSTRAINT observation_run_boundary_ck CHECK (
        (boundary IS NULL AND boundary_digest IS NULL AND capabilities IS NULL)
        OR (boundary IS NOT NULL AND jsonb_typeof(boundary) = 'object' AND octet_length(boundary::text) <= 65536
            AND boundary_digest IS NOT NULL AND octet_length(boundary_digest) = 32
            AND capabilities IS NOT NULL AND jsonb_typeof(capabilities) = 'array'
            AND jsonb_array_length(capabilities) <= 16)),
    ADD CONSTRAINT observation_run_source_identity_ck CHECK (
        source_identity IS NULL OR source_identity ~ '^[0-9A-Za-z][0-9A-Za-z.:_-]{0,127}$'),
    -- The source identity is reported by the completion, so an open run has none.
    ADD CONSTRAINT observation_run_source_identity_closed_ck CHECK (source_identity IS NULL OR status <> 'OPEN');

CREATE INDEX observation_run_by_boundary ON observation_run (source_system, boundary_digest) WHERE boundary_digest IS NOT NULL;

-- The boundary and the claimed capabilities are part of a run's identity: replace the guard (V2's
-- version did not know these columns) so that they never change either.
CREATE OR REPLACE FUNCTION observation_run_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'observation runs are never deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.status <> 'OPEN' THEN
        RAISE EXCEPTION 'observation run % is closed (%) and cannot change', OLD.run_id, OLD.status
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.run_id, NEW.source_system, NEW.connector_instance, NEW.connector_type, NEW.connector_version,
        NEW.delivered_by, NEW.mode, NEW.from_cursor, NEW.scope, NEW.started_at, NEW.received_at, NEW.start_digest,
        NEW.boundary, NEW.boundary_digest, NEW.capabilities)
       IS DISTINCT FROM
       (OLD.run_id, OLD.source_system, OLD.connector_instance, OLD.connector_type, OLD.connector_version,
        OLD.delivered_by, OLD.mode, OLD.from_cursor, OLD.scope, OLD.started_at, OLD.received_at, OLD.start_digest,
        OLD.boundary, OLD.boundary_digest, OLD.capabilities) THEN
        RAISE EXCEPTION 'the identity of observation run % cannot change', OLD.run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION observation_run_guard() FROM PUBLIC;

-- --- Partitions ----------------------------------------------------------------------------------

ALTER TABLE observation_coverage
    ADD COLUMN partition   text,
    ADD COLUMN consistency text;

-- One entry per run, partition and type; entries before V3 have no partition and stay unique per type.
ALTER TABLE observation_coverage DROP CONSTRAINT observation_coverage_pk;
ALTER TABLE observation_coverage
    ADD CONSTRAINT observation_coverage_entry_uk UNIQUE NULLS NOT DISTINCT (run_id, partition, observed_type),
    ADD CONSTRAINT observation_coverage_partition_ck CHECK (
        partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)$'),
    ADD CONSTRAINT observation_coverage_consistency_ck CHECK (
        (partition IS NULL AND consistency IS NULL)
        OR (partition IS NOT NULL AND consistency IN ('POINT_IN_TIME', 'BRACKETED', 'FUZZY'))),
    -- A failed or unsupported entry observed nothing, so it claims no consistency.
    ADD CONSTRAINT observation_coverage_claims_ck CHECK (
        consistency IS NULL OR status IN ('COMPLETE', 'PARTIAL') OR consistency = 'FUZZY');

ALTER TABLE object_observation ADD COLUMN partition text;
ALTER TABLE relationship_observation ADD COLUMN partition text;
ALTER TABLE source_object ADD COLUMN partition text;
ALTER TABLE source_relationship ADD COLUMN partition text;

ALTER TABLE object_observation ADD CONSTRAINT object_observation_partition_ck CHECK (
    partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)$');
ALTER TABLE relationship_observation ADD CONSTRAINT relationship_observation_partition_ck CHECK (
    partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)$');
ALTER TABLE source_object ADD CONSTRAINT source_object_partition_ck CHECK (
    partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)$');
ALTER TABLE source_relationship ADD CONSTRAINT source_relationship_partition_ck CHECK (
    partition IS NULL OR partition ~ '^(source|cluster|namespace:[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)$');

-- Negative observations are marked per source, type and partition.
CREATE INDEX source_object_by_partition ON source_object (source_system, object_type, partition) WHERE presence = 'OBSERVED';
CREATE INDEX source_relationship_by_partition ON source_relationship (source_system, relationship_type, partition)
    WHERE presence = 'OBSERVED';

COMMENT ON COLUMN observation_run.boundary IS
    'Canonical coverage boundary requested by the run (M1.2). NULL for runs before V3: equivalent to no run.';
COMMENT ON COLUMN observation_run.source_identity IS
    'Identity the source reported for itself (Kubernetes: kube-system namespace UID). Equal identities are required for equivalence.';

-- --- Privileges ----------------------------------------------------------------------------------

-- The runtime role writes the new columns only as V2 allowed it to write their rows: runs and
-- published rows through column-limited updates; log rows by insert only.
GRANT UPDATE (source_identity) ON TABLE observation_run TO identivyr_app;
GRANT UPDATE (partition) ON TABLE source_object TO identivyr_app;
GRANT UPDATE (partition) ON TABLE source_relationship TO identivyr_app;
