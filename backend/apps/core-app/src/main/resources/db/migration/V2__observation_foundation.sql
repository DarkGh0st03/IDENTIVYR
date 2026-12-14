-- Observation foundation (M1.1). Decisions: docs/05-architecture-design/adr/ADR-037-observation-model-and-ingestion.md
--
-- Applied by identivyr_migrator acting as identivyr_owner, like V1. V1 is unchanged.
--
-- Two layers:
--   1. The observation log: runs, their batches, every object and relationship observation as delivered,
--      per-type coverage and classified problems. Append-only (privileges and triggers); a run's
--      observations are staged here while the run is OPEN and are never visible as current knowledge
--      until the run is published.
--   2. Published knowledge: one row per source object and source relationship (stable identity: source
--      system, type, native id), plus every version of each object's facts. Written only by the
--      publication transaction of a run. Versions are append-only; nothing is ever deleted; absence is
--      recorded as "not observed in a complete run", never as deletion.
--
-- Run lifecycle: OPEN -> PUBLISHED | FAILED | ABANDONED. Closed runs are immutable. At most one OPEN run
-- per source system, so runs of a source are published in the order they started.

CREATE FUNCTION observation_reject_modification() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'observations are append-only: % on %.% is not allowed', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$;

-- --- Runs ----------------------------------------------------------------------------------------

CREATE TABLE observation_run (
    run_id             uuid        NOT NULL,
    source_system      text        NOT NULL,
    connector_instance text        NOT NULL,
    connector_type     text        NOT NULL,
    connector_version  text        NOT NULL,
    delivered_by       text        NOT NULL,
    mode               text        NOT NULL,
    from_cursor        text,
    scope              jsonb       NOT NULL,
    started_at         timestamptz NOT NULL,
    received_at        timestamptz NOT NULL,
    last_activity_at   timestamptz NOT NULL,
    start_digest       bytea       NOT NULL,
    status             text        NOT NULL,
    outcome            text,
    consistency        text,
    batch_count        integer,
    object_count       bigint,
    relationship_count bigint,
    next_cursor        text,
    source_version     text,
    finished_at        timestamptz,
    closed_at          timestamptz,
    completion_digest  bytea,
    CONSTRAINT observation_run_pk PRIMARY KEY (run_id),
    CONSTRAINT observation_run_source_ck CHECK (source_system ~ '^[a-z][a-z0-9-]{0,62}$'),
    CONSTRAINT observation_run_instance_ck CHECK (connector_instance ~ '^[a-z][a-z0-9-]{0,62}$'),
    CONSTRAINT observation_run_type_ck CHECK (connector_type ~ '^[a-z][a-z0-9-]{0,62}$'),
    CONSTRAINT observation_run_version_ck CHECK (connector_version ~ '^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$'),
    CONSTRAINT observation_run_delivered_by_ck CHECK (delivered_by ~ '^spiffe://[a-z0-9./_-]{1,250}$'),
    CONSTRAINT observation_run_mode_ck CHECK (mode IN ('FULL', 'INCREMENTAL')),
    CONSTRAINT observation_run_cursor_ck CHECK (
        (mode = 'FULL' AND from_cursor IS NULL)
        OR (mode = 'INCREMENTAL' AND from_cursor IS NOT NULL AND length(from_cursor) <= 1024)),
    CONSTRAINT observation_run_scope_ck CHECK (jsonb_typeof(scope) = 'array' AND jsonb_array_length(scope) BETWEEN 1 AND 32),
    CONSTRAINT observation_run_start_digest_ck CHECK (octet_length(start_digest) = 32),
    CONSTRAINT observation_run_status_ck CHECK (status IN ('OPEN', 'PUBLISHED', 'FAILED', 'ABANDONED')),
    CONSTRAINT observation_run_outcome_ck CHECK (outcome IS NULL OR outcome IN ('COMPLETE', 'PARTIAL', 'FAILED')),
    CONSTRAINT observation_run_consistency_ck CHECK (consistency IS NULL OR consistency IN ('POINT_IN_TIME', 'BRACKETED', 'FUZZY')),
    -- Each status has exactly the fields it needs. Written so that no branch can evaluate to UNKNOWN.
    CONSTRAINT observation_run_lifecycle_ck CHECK (
        (status = 'OPEN' AND outcome IS NULL AND consistency IS NULL AND closed_at IS NULL AND completion_digest IS NULL
            AND next_cursor IS NULL)
        OR (status = 'ABANDONED' AND outcome IS NULL AND closed_at IS NOT NULL AND completion_digest IS NULL
            AND next_cursor IS NULL)
        OR (status = 'PUBLISHED' AND outcome IS NOT NULL AND outcome IN ('COMPLETE', 'PARTIAL') AND consistency IS NOT NULL
            AND closed_at IS NOT NULL AND completion_digest IS NOT NULL AND batch_count IS NOT NULL
            AND object_count IS NOT NULL AND relationship_count IS NOT NULL AND finished_at IS NOT NULL)
        OR (status = 'FAILED' AND outcome IS NOT NULL AND outcome = 'FAILED' AND consistency IS NOT NULL
            AND closed_at IS NOT NULL AND completion_digest IS NOT NULL AND next_cursor IS NULL
            AND batch_count IS NOT NULL AND object_count IS NOT NULL AND relationship_count IS NOT NULL
            AND finished_at IS NOT NULL)),
    -- Only a complete run moves a cursor.
    CONSTRAINT observation_run_next_cursor_ck CHECK (
        next_cursor IS NULL OR (outcome IS NOT NULL AND outcome = 'COMPLETE' AND length(next_cursor) <= 1024)),
    CONSTRAINT observation_run_completion_digest_ck CHECK (completion_digest IS NULL OR octet_length(completion_digest) = 32),
    CONSTRAINT observation_run_counts_ck CHECK (
        (batch_count IS NULL OR batch_count BETWEEN 0 AND 100000)
        AND (object_count IS NULL OR object_count >= 0) AND (relationship_count IS NULL OR relationship_count >= 0)),
    CONSTRAINT observation_run_source_version_ck CHECK (source_version IS NULL OR length(source_version) <= 512)
);

-- Concurrency control: one open run per source system.
CREATE UNIQUE INDEX observation_run_one_open_per_source ON observation_run (source_system) WHERE status = 'OPEN';
CREATE INDEX observation_run_by_source ON observation_run (source_system, started_at DESC);

COMMENT ON TABLE observation_run IS
    'Discovery runs (ADR-037). OPEN runs are staging; only PUBLISHED runs change published knowledge.';

-- Closed runs are immutable; an open run may only move to a closed state; identity fields never change.
CREATE FUNCTION observation_run_guard() RETURNS trigger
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
        NEW.delivered_by, NEW.mode, NEW.from_cursor, NEW.scope, NEW.started_at, NEW.received_at, NEW.start_digest)
       IS DISTINCT FROM
       (OLD.run_id, OLD.source_system, OLD.connector_instance, OLD.connector_type, OLD.connector_version,
        OLD.delivered_by, OLD.mode, OLD.from_cursor, OLD.scope, OLD.started_at, OLD.received_at, OLD.start_digest) THEN
        RAISE EXCEPTION 'the identity of observation run % cannot change', OLD.run_id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER observation_run_guard BEFORE UPDATE OR DELETE ON observation_run
    FOR EACH ROW EXECUTE FUNCTION observation_run_guard();
CREATE TRIGGER observation_run_no_truncate BEFORE TRUNCATE ON observation_run
    FOR EACH STATEMENT EXECUTE FUNCTION observation_reject_modification();

-- --- Observation log -----------------------------------------------------------------------------

CREATE TABLE observation_batch (
    run_id             uuid        NOT NULL,
    sequence           integer     NOT NULL,
    digest             bytea       NOT NULL,
    object_count       integer     NOT NULL,
    relationship_count integer     NOT NULL,
    received_at        timestamptz NOT NULL,
    CONSTRAINT observation_batch_pk PRIMARY KEY (run_id, sequence),
    CONSTRAINT observation_batch_run_fk FOREIGN KEY (run_id) REFERENCES observation_run (run_id),
    CONSTRAINT observation_batch_sequence_ck CHECK (sequence BETWEEN 0 AND 99999),
    CONSTRAINT observation_batch_digest_ck CHECK (octet_length(digest) = 32),
    CONSTRAINT observation_batch_counts_ck CHECK (object_count >= 0 AND relationship_count >= 0
        AND object_count + relationship_count BETWEEN 1 AND 1000)
);

CREATE TABLE object_observation (
    observation_id uuid        NOT NULL,
    run_id         uuid        NOT NULL,
    sequence       integer     NOT NULL,
    source_system  text        NOT NULL,
    object_type    text        NOT NULL,
    native_id      text        NOT NULL,
    facts          jsonb       NOT NULL,
    facts_digest   bytea       NOT NULL,
    locator        text        NOT NULL,
    observed_at    timestamptz NOT NULL,
    uncertainties  text[]      NOT NULL,
    CONSTRAINT object_observation_pk PRIMARY KEY (observation_id),
    CONSTRAINT object_observation_batch_fk FOREIGN KEY (run_id, sequence) REFERENCES observation_batch (run_id, sequence),
    -- An object is observed at most once per run.
    CONSTRAINT object_observation_once_per_run_uk UNIQUE (run_id, source_system, object_type, native_id),
    CONSTRAINT object_observation_source_ck CHECK (source_system ~ '^[a-z][a-z0-9-]{0,62}$'),
    CONSTRAINT object_observation_type_ck CHECK (object_type ~ '^[a-z][a-z0-9-]{0,30}(\.[a-z][a-z0-9-]{0,30}){1,2}$'),
    CONSTRAINT object_observation_native_id_ck CHECK (length(native_id) BETWEEN 1 AND 256),
    CONSTRAINT object_observation_facts_ck CHECK (jsonb_typeof(facts) = 'object' AND octet_length(facts::text) <= 131072),
    CONSTRAINT object_observation_digest_ck CHECK (octet_length(facts_digest) = 32),
    CONSTRAINT object_observation_locator_ck CHECK (length(locator) BETWEEN 1 AND 256),
    CONSTRAINT object_observation_uncertainties_ck
        CHECK (uncertainties <@ ARRAY['CONCURRENT_CHANGE_POSSIBLE', 'UNRESOLVED_REFERENCE']::text[])
);

CREATE INDEX object_observation_by_object ON object_observation (source_system, object_type, native_id);

CREATE TABLE relationship_observation (
    observation_id    uuid        NOT NULL,
    run_id            uuid        NOT NULL,
    sequence          integer     NOT NULL,
    source_system     text        NOT NULL,
    relationship_type text        NOT NULL,
    from_type         text        NOT NULL,
    from_native_id    text        NOT NULL,
    to_type           text        NOT NULL,
    to_native_id      text        NOT NULL,
    locator           text        NOT NULL,
    observed_at       timestamptz NOT NULL,
    uncertainties     text[]      NOT NULL,
    CONSTRAINT relationship_observation_pk PRIMARY KEY (observation_id),
    CONSTRAINT relationship_observation_batch_fk FOREIGN KEY (run_id, sequence) REFERENCES observation_batch (run_id, sequence),
    CONSTRAINT relationship_observation_once_per_run_uk
        UNIQUE (run_id, source_system, relationship_type, from_type, from_native_id, to_type, to_native_id),
    CONSTRAINT relationship_observation_source_ck CHECK (source_system ~ '^[a-z][a-z0-9-]{0,62}$'),
    CONSTRAINT relationship_observation_types_ck CHECK (
        relationship_type ~ '^[a-z][a-z0-9-]{0,30}(\.[a-z][a-z0-9-]{0,30}){1,2}$'
        AND from_type ~ '^[a-z][a-z0-9-]{0,30}(\.[a-z][a-z0-9-]{0,30}){1,2}$'
        AND to_type ~ '^[a-z][a-z0-9-]{0,30}(\.[a-z][a-z0-9-]{0,30}){1,2}$'),
    CONSTRAINT relationship_observation_ids_ck CHECK (
        length(from_native_id) BETWEEN 1 AND 256 AND length(to_native_id) BETWEEN 1 AND 256),
    CONSTRAINT relationship_observation_locator_ck CHECK (length(locator) BETWEEN 1 AND 256),
    CONSTRAINT relationship_observation_uncertainties_ck
        CHECK (uncertainties <@ ARRAY['CONCURRENT_CHANGE_POSSIBLE', 'UNRESOLVED_REFERENCE']::text[])
);

CREATE TABLE observation_coverage (
    run_id        uuid   NOT NULL,
    kind          text   NOT NULL,
    observed_type text   NOT NULL,
    status        text   NOT NULL,
    observed      bigint NOT NULL,
    rejected      bigint NOT NULL,
    CONSTRAINT observation_coverage_pk PRIMARY KEY (run_id, observed_type),
    CONSTRAINT observation_coverage_run_fk FOREIGN KEY (run_id) REFERENCES observation_run (run_id),
    CONSTRAINT observation_coverage_kind_ck CHECK (kind IN ('object', 'relationship')),
    CONSTRAINT observation_coverage_type_ck CHECK (observed_type ~ '^[a-z][a-z0-9-]{0,30}(\.[a-z][a-z0-9-]{0,30}){1,2}$'),
    CONSTRAINT observation_coverage_status_ck CHECK (
        (status = 'COMPLETE' AND rejected = 0)
        OR (status = 'PARTIAL')
        OR (status = 'FAILED' AND observed = 0)
        OR (status = 'UNSUPPORTED' AND observed = 0 AND rejected = 0)),
    CONSTRAINT observation_coverage_counts_ck CHECK (observed >= 0 AND rejected >= 0)
);

CREATE TABLE observation_problem (
    run_id      uuid     NOT NULL,
    ordinal     smallint NOT NULL,
    error_class text     NOT NULL,
    code        text     NOT NULL,
    locator     text,
    occurrences bigint   NOT NULL,
    CONSTRAINT observation_problem_pk PRIMARY KEY (run_id, ordinal),
    CONSTRAINT observation_problem_run_fk FOREIGN KEY (run_id) REFERENCES observation_run (run_id),
    CONSTRAINT observation_problem_ordinal_ck CHECK (ordinal BETWEEN 0 AND 99),
    CONSTRAINT observation_problem_class_ck CHECK (error_class IN ('UNAVAILABLE', 'TIMEOUT', 'AUTHENTICATION',
        'AUTHORIZATION', 'CONFIGURATION', 'INVALID_SOURCE_DATA', 'UNSUPPORTED', 'LIMIT_EXCEEDED', 'INTERNAL')),
    CONSTRAINT observation_problem_code_ck CHECK (code ~ '^[a-z][a-z0-9-]{0,30}(\.[a-z][a-z0-9-]{0,30}){1,3}$'),
    CONSTRAINT observation_problem_locator_ck CHECK (locator IS NULL OR length(locator) BETWEEN 1 AND 256),
    CONSTRAINT observation_problem_occurrences_ck CHECK (occurrences >= 1)
);

-- --- Published knowledge -------------------------------------------------------------------------

CREATE TABLE source_object (
    object_id         bigint      GENERATED ALWAYS AS IDENTITY,
    source_system     text        NOT NULL,
    object_type       text        NOT NULL,
    native_id         text        NOT NULL,
    first_run_id      uuid        NOT NULL,
    first_observed_at timestamptz NOT NULL,
    last_run_id       uuid        NOT NULL,
    last_observed_at  timestamptz NOT NULL,
    presence          text        NOT NULL,
    presence_run_id   uuid        NOT NULL,
    current_version   integer     NOT NULL,
    CONSTRAINT source_object_pk PRIMARY KEY (object_id),
    CONSTRAINT source_object_identity_uk UNIQUE (source_system, object_type, native_id),
    CONSTRAINT source_object_first_run_fk FOREIGN KEY (first_run_id) REFERENCES observation_run (run_id),
    CONSTRAINT source_object_last_run_fk FOREIGN KEY (last_run_id) REFERENCES observation_run (run_id),
    CONSTRAINT source_object_presence_run_fk FOREIGN KEY (presence_run_id) REFERENCES observation_run (run_id),
    CONSTRAINT source_object_presence_ck CHECK (presence IN ('OBSERVED', 'NOT_OBSERVED_IN_COMPLETE_RUN')),
    CONSTRAINT source_object_version_ck CHECK (current_version >= 0)
);

COMMENT ON COLUMN source_object.presence IS
    'OBSERVED, or NOT_OBSERVED_IN_COMPLETE_RUN: absent from a full run with complete coverage of the type. Never "deleted".';

CREATE TABLE source_object_version (
    object_id      bigint      NOT NULL,
    version        integer     NOT NULL,
    facts          jsonb       NOT NULL,
    facts_digest   bytea       NOT NULL,
    run_id         uuid        NOT NULL,
    observation_id uuid        NOT NULL,
    observed_at    timestamptz NOT NULL,
    recorded_at    timestamptz NOT NULL,
    CONSTRAINT source_object_version_pk PRIMARY KEY (object_id, version),
    CONSTRAINT source_object_version_object_fk FOREIGN KEY (object_id) REFERENCES source_object (object_id),
    CONSTRAINT source_object_version_run_fk FOREIGN KEY (run_id) REFERENCES observation_run (run_id),
    CONSTRAINT source_object_version_observation_fk FOREIGN KEY (observation_id) REFERENCES object_observation (observation_id),
    CONSTRAINT source_object_version_number_ck CHECK (version >= 1),
    CONSTRAINT source_object_version_digest_ck CHECK (octet_length(facts_digest) = 32)
);

CREATE TABLE source_relationship (
    relationship_id   bigint      GENERATED ALWAYS AS IDENTITY,
    source_system     text        NOT NULL,
    relationship_type text        NOT NULL,
    from_type         text        NOT NULL,
    from_native_id    text        NOT NULL,
    to_type           text        NOT NULL,
    to_native_id      text        NOT NULL,
    first_run_id      uuid        NOT NULL,
    first_observed_at timestamptz NOT NULL,
    last_run_id       uuid        NOT NULL,
    last_observed_at  timestamptz NOT NULL,
    presence          text        NOT NULL,
    presence_run_id   uuid        NOT NULL,
    CONSTRAINT source_relationship_pk PRIMARY KEY (relationship_id),
    CONSTRAINT source_relationship_identity_uk
        UNIQUE (source_system, relationship_type, from_type, from_native_id, to_type, to_native_id),
    CONSTRAINT source_relationship_first_run_fk FOREIGN KEY (first_run_id) REFERENCES observation_run (run_id),
    CONSTRAINT source_relationship_last_run_fk FOREIGN KEY (last_run_id) REFERENCES observation_run (run_id),
    CONSTRAINT source_relationship_presence_run_fk FOREIGN KEY (presence_run_id) REFERENCES observation_run (run_id),
    CONSTRAINT source_relationship_presence_ck CHECK (presence IN ('OBSERVED', 'NOT_OBSERVED_IN_COMPLETE_RUN'))
);

-- Published rows: identity and first sighting never change; the version only moves forward; no delete.
CREATE FUNCTION source_object_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'published source objects are never deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.object_id, NEW.source_system, NEW.object_type, NEW.native_id, NEW.first_run_id, NEW.first_observed_at)
       IS DISTINCT FROM
       (OLD.object_id, OLD.source_system, OLD.object_type, OLD.native_id, OLD.first_run_id, OLD.first_observed_at) THEN
        RAISE EXCEPTION 'the identity of a source object cannot change' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.current_version < OLD.current_version THEN
        RAISE EXCEPTION 'the version of a source object cannot go back' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION source_relationship_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'published source relationships are never deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.relationship_id, NEW.source_system, NEW.relationship_type, NEW.from_type, NEW.from_native_id, NEW.to_type,
        NEW.to_native_id, NEW.first_run_id, NEW.first_observed_at)
       IS DISTINCT FROM
       (OLD.relationship_id, OLD.source_system, OLD.relationship_type, OLD.from_type, OLD.from_native_id, OLD.to_type,
        OLD.to_native_id, OLD.first_run_id, OLD.first_observed_at) THEN
        RAISE EXCEPTION 'the identity of a source relationship cannot change' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

-- At commit: every published object has a current version that exists (a new object gets version 0 and
-- its first version within the same transaction). A deferred trigger's NEW is the row as it was when
-- the event was queued, so the check reads the row's state at commit instead.
CREATE FUNCTION source_object_has_version() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    committed integer;
BEGIN
    SELECT o.current_version INTO committed FROM identivyr.source_object o WHERE o.object_id = NEW.object_id;
    IF NOT EXISTS (SELECT 1 FROM identivyr.source_object_version v
                    WHERE v.object_id = NEW.object_id AND v.version = committed) THEN
        RAISE EXCEPTION 'source object % has no version %', NEW.object_id, committed
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER source_object_guard BEFORE UPDATE OR DELETE ON source_object
    FOR EACH ROW EXECUTE FUNCTION source_object_guard();
CREATE CONSTRAINT TRIGGER source_object_has_version AFTER INSERT OR UPDATE ON source_object
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION source_object_has_version();
CREATE TRIGGER source_relationship_guard BEFORE UPDATE OR DELETE ON source_relationship
    FOR EACH ROW EXECUTE FUNCTION source_relationship_guard();

-- Append-only tables: no UPDATE, DELETE or TRUNCATE for anyone, the owner included.
CREATE TRIGGER observation_batch_append_only BEFORE UPDATE OR DELETE ON observation_batch
    FOR EACH ROW EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER object_observation_append_only BEFORE UPDATE OR DELETE ON object_observation
    FOR EACH ROW EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER relationship_observation_append_only BEFORE UPDATE OR DELETE ON relationship_observation
    FOR EACH ROW EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER observation_coverage_append_only BEFORE UPDATE OR DELETE ON observation_coverage
    FOR EACH ROW EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER observation_problem_append_only BEFORE UPDATE OR DELETE ON observation_problem
    FOR EACH ROW EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER source_object_version_append_only BEFORE UPDATE OR DELETE ON source_object_version
    FOR EACH ROW EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER observation_batch_no_truncate BEFORE TRUNCATE ON observation_batch
    FOR EACH STATEMENT EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER object_observation_no_truncate BEFORE TRUNCATE ON object_observation
    FOR EACH STATEMENT EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER relationship_observation_no_truncate BEFORE TRUNCATE ON relationship_observation
    FOR EACH STATEMENT EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER observation_coverage_no_truncate BEFORE TRUNCATE ON observation_coverage
    FOR EACH STATEMENT EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER observation_problem_no_truncate BEFORE TRUNCATE ON observation_problem
    FOR EACH STATEMENT EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER source_object_no_truncate BEFORE TRUNCATE ON source_object
    FOR EACH STATEMENT EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER source_object_version_no_truncate BEFORE TRUNCATE ON source_object_version
    FOR EACH STATEMENT EXECUTE FUNCTION observation_reject_modification();
CREATE TRIGGER source_relationship_no_truncate BEFORE TRUNCATE ON source_relationship
    FOR EACH STATEMENT EXECUTE FUNCTION observation_reject_modification();

-- --- Privileges: least privilege for the runtime role --------------------------------------------

REVOKE ALL ON TABLE observation_run, observation_batch, object_observation, relationship_observation,
    observation_coverage, observation_problem, source_object, source_object_version, source_relationship FROM PUBLIC;
REVOKE ALL ON FUNCTION observation_reject_modification(), observation_run_guard(), source_object_guard(),
    source_relationship_guard(), source_object_has_version() FROM PUBLIC;

-- Log tables: read and append only.
GRANT SELECT, INSERT ON TABLE observation_batch, object_observation, relationship_observation,
    observation_coverage, observation_problem, source_object_version TO identivyr_app;
-- Runs: insert, and update only the lifecycle columns (the guard trigger enforces the transitions).
GRANT SELECT, INSERT ON TABLE observation_run TO identivyr_app;
GRANT UPDATE (last_activity_at, status, outcome, consistency, batch_count, object_count, relationship_count,
    next_cursor, source_version, finished_at, closed_at, completion_digest) ON TABLE observation_run TO identivyr_app;
-- Published knowledge: insert, and update only the sighting and version columns. Never delete.
GRANT SELECT, INSERT ON TABLE source_object, source_relationship TO identivyr_app;
GRANT UPDATE (last_run_id, last_observed_at, presence, presence_run_id, current_version) ON TABLE source_object TO identivyr_app;
GRANT UPDATE (last_run_id, last_observed_at, presence, presence_run_id) ON TABLE source_relationship TO identivyr_app;
GRANT USAGE ON SEQUENCE source_object_object_id_seq, source_relationship_relationship_id_seq TO identivyr_app;
