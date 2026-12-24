-- Asynchronous completion of an observation run (R-1). Decision: ADR-047, amending ADR-037 and ADR-041.
--
-- Applied by identivyr_migrator acting as identivyr_owner, like V1 to V7, which are unchanged.
--
-- One state is added, COMPLETING: the completion was received and stored, and the run is not published yet.
--
--   OPEN       -> COMPLETING   completion received with something to publish; answered 202
--   OPEN       -> FAILED       completion received, outcome FAILED: nothing to publish (as before)
--   OPEN       -> REJECTED     source identity refused at receipt (as before)
--   OPEN       -> ABANDONED    as before
--   COMPLETING -> COMPLETING   a publication attempt is recorded, before it is made; or, after one failed,
--                              the next is put off
--   COMPLETING -> PUBLISHED    the publication, in one transaction
--   COMPLETING -> REJECTED     AUTHORIZATION_REVOKED, PUBLICATION_FAILED, or a source-identity reason
--
-- OPEN -> PUBLISHED no longer exists: nothing is published that was not first received and stored. A
-- COMPLETING run never reopens and is never abandoned. No stored row is changed.

ALTER TABLE observation_run
    ADD COLUMN completion_document    text,
    ADD COLUMN completion_received_at timestamptz,
    ADD COLUMN publication_attempts   integer,
    ADD COLUMN publication_due_at     timestamptz;

COMMENT ON COLUMN observation_run.completion_document IS
    'COMPLETING only: the received completion in canonical JSON (coverage, counts, problem codes, cursor; no observation). '
    'Its SHA-256 is completion_digest. Removed when the run closes.';
COMMENT ON COLUMN observation_run.completion_received_at IS
    'When the core received the completion of a run that was COMPLETING. NULL for runs closed at receipt or before V8.';
COMMENT ON COLUMN observation_run.publication_attempts IS
    'Publication attempts begun, each recorded before it is made. The number is also the fencing token: only the holder of the '
    'latest attempt may publish. NULL for runs that were never COMPLETING.';
COMMENT ON COLUMN observation_run.publication_due_at IS
    'COMPLETING only: no worker begins another attempt before this time.';

ALTER TABLE observation_run DROP CONSTRAINT observation_run_status_ck;
ALTER TABLE observation_run ADD CONSTRAINT observation_run_status_ck
    CHECK (status IN ('OPEN', 'COMPLETING', 'PUBLISHED', 'FAILED', 'REJECTED', 'ABANDONED'));

-- The fields of a received completion, by state. Separate from V6's rule, so that this one says only what
-- V8 adds. Written so that no branch can evaluate to UNKNOWN.
ALTER TABLE observation_run ADD CONSTRAINT observation_run_completing_ck CHECK (
    (status = 'COMPLETING' AND completion_document IS NOT NULL AND octet_length(completion_document) <= 16777216
        AND completion_received_at IS NOT NULL AND publication_attempts IS NOT NULL AND publication_attempts BETWEEN 0 AND 100
        AND publication_due_at IS NOT NULL)
    OR (status IN ('OPEN', 'FAILED', 'ABANDONED') AND completion_document IS NULL AND completion_received_at IS NULL
        AND publication_attempts IS NULL AND publication_due_at IS NULL)
    OR (status IN ('PUBLISHED', 'REJECTED') AND completion_document IS NULL AND publication_due_at IS NULL
        AND ((completion_received_at IS NULL AND publication_attempts IS NULL)
             OR (completion_received_at IS NOT NULL AND publication_attempts IS NOT NULL AND publication_attempts BETWEEN 0 AND 100))));

-- V6's rule with the new state, and with the two reasons a received completion can be refused for.
ALTER TABLE observation_run DROP CONSTRAINT observation_run_lifecycle_ck;
ALTER TABLE observation_run ADD CONSTRAINT observation_run_lifecycle_ck CHECK (
    (status = 'OPEN' AND outcome IS NULL AND consistency IS NULL AND closed_at IS NULL AND completion_digest IS NULL
        AND next_cursor IS NULL AND close_reason IS NULL AND claimed_source_identity IS NULL
        AND expected_source_identity IS NULL AND closed_by IS NULL AND close_event_id IS NULL
        AND rejection_basis IS NULL)
    -- What was reported is kept from the receipt on; the reported source identity is not, because a source
    -- is bound by PUBLISHED runs only.
    OR (status = 'COMPLETING' AND outcome IS NOT NULL AND outcome IN ('COMPLETE', 'PARTIAL') AND consistency IS NOT NULL
        AND closed_at IS NULL AND completion_digest IS NOT NULL AND batch_count IS NOT NULL
        AND object_count IS NOT NULL AND relationship_count IS NOT NULL AND finished_at IS NOT NULL
        AND next_cursor IS NULL AND source_identity IS NULL AND close_reason IS NULL AND claimed_source_identity IS NULL
        AND expected_source_identity IS NULL AND closed_by IS NULL AND close_event_id IS NULL AND rejection_basis IS NULL)
    OR (status = 'ABANDONED' AND outcome IS NULL AND closed_at IS NOT NULL AND completion_digest IS NULL
        AND next_cursor IS NULL AND claimed_source_identity IS NULL AND expected_source_identity IS NULL
        AND rejection_basis IS NULL
        AND ((close_reason IS NULL AND closed_by IS NULL AND close_event_id IS NULL)
             OR (close_reason IS NOT NULL AND close_reason = 'STALE' AND closed_by IS NULL AND close_event_id IS NULL)
             OR (close_reason IS NOT NULL AND close_reason = 'EXPLICIT' AND closed_by IS NOT NULL
                 AND close_event_id IS NOT NULL)))
    OR (status = 'PUBLISHED' AND outcome IS NOT NULL AND outcome IN ('COMPLETE', 'PARTIAL') AND consistency IS NOT NULL
        AND closed_at IS NOT NULL AND completion_digest IS NOT NULL AND batch_count IS NOT NULL
        AND object_count IS NOT NULL AND relationship_count IS NOT NULL AND finished_at IS NOT NULL
        AND close_reason IS NULL AND claimed_source_identity IS NULL AND expected_source_identity IS NULL
        AND closed_by IS NULL AND close_event_id IS NULL AND rejection_basis IS NULL)
    OR (status = 'FAILED' AND outcome IS NOT NULL AND outcome = 'FAILED' AND consistency IS NOT NULL
        AND closed_at IS NOT NULL AND completion_digest IS NOT NULL AND next_cursor IS NULL
        AND batch_count IS NOT NULL AND object_count IS NOT NULL AND relationship_count IS NOT NULL
        AND finished_at IS NOT NULL AND close_reason IS NULL AND claimed_source_identity IS NULL
        AND expected_source_identity IS NULL AND closed_by IS NULL AND close_event_id IS NULL
        AND rejection_basis IS NULL)
    OR (status = 'REJECTED' AND outcome IS NOT NULL AND consistency IS NOT NULL AND closed_at IS NOT NULL
        AND completion_digest IS NOT NULL AND next_cursor IS NULL AND batch_count IS NOT NULL
        AND object_count IS NOT NULL AND relationship_count IS NOT NULL AND finished_at IS NOT NULL
        AND source_identity IS NULL AND closed_by IS NULL AND close_event_id IS NULL AND close_reason IS NOT NULL
        AND ((close_reason = 'SOURCE_IDENTITY_MISMATCH' AND rejection_basis IS NOT NULL AND rejection_basis = 'POLICY_PIN'
                  AND claimed_source_identity IS NOT NULL AND expected_source_identity IS NOT NULL)
             OR (close_reason = 'SOURCE_IDENTITY_CHANGED' AND rejection_basis IS NOT NULL
                  AND rejection_basis = 'SOURCE_BINDING' AND claimed_source_identity IS NOT NULL
                  AND expected_source_identity IS NOT NULL)
             OR (close_reason = 'SOURCE_IDENTITY_ABSENT' AND rejection_basis IS NOT NULL
                  AND claimed_source_identity IS NULL AND expected_source_identity IS NOT NULL)
             -- V8: refused after the receipt. No identity was compared, so there is none to record.
             OR (close_reason IN ('AUTHORIZATION_REVOKED', 'PUBLICATION_FAILED') AND rejection_basis IS NULL
                  AND claimed_source_identity IS NULL AND expected_source_identity IS NULL
                  AND completion_received_at IS NOT NULL))));

-- One run in progress for each source: open, or received and not closed. It bounds the received work too.
DROP INDEX observation_run_one_open_per_source;
CREATE UNIQUE INDEX observation_run_one_in_progress_per_source ON observation_run (source_system)
    WHERE status IN ('OPEN', 'COMPLETING');
-- What a worker looks for.
CREATE INDEX observation_run_publication_due ON observation_run (publication_due_at, run_id) WHERE status = 'COMPLETING';

-- --- Transitions ---------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION observation_run_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'observation runs are never deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.status NOT IN ('OPEN', 'COMPLETING') THEN
        RAISE EXCEPTION 'observation run % is closed (%) and cannot change', OLD.run_id, OLD.status
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT ((OLD.status = 'OPEN' AND NEW.status IN ('OPEN', 'COMPLETING', 'FAILED', 'REJECTED', 'ABANDONED'))
            OR (OLD.status = 'COMPLETING' AND NEW.status IN ('COMPLETING', 'PUBLISHED', 'REJECTED'))) THEN
        RAISE EXCEPTION 'observation run % cannot go from % to %', OLD.run_id, OLD.status, NEW.status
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
    IF OLD.status = 'OPEN' AND NEW.status = 'COMPLETING' THEN
        -- The document is the one the digest names, whatever the application says.
        IF NEW.completion_digest IS DISTINCT FROM sha256(convert_to(NEW.completion_document, 'UTF8'))
           OR NEW.publication_attempts IS DISTINCT FROM 0 THEN
            RAISE EXCEPTION 'the completion of observation run % is not received as delivered', OLD.run_id
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF OLD.status = 'OPEN' AND NEW.completion_received_at IS NOT NULL THEN
        RAISE EXCEPTION 'observation run % was closed at receipt', OLD.run_id USING ERRCODE = 'check_violation';
    ELSIF OLD.status = 'COMPLETING' THEN
        -- A received completion never changes, and only the document may go, when the run closes.
        IF (NEW.completion_digest, NEW.completion_received_at, NEW.outcome, NEW.consistency, NEW.batch_count,
            NEW.object_count, NEW.relationship_count, NEW.finished_at)
           IS DISTINCT FROM
           (OLD.completion_digest, OLD.completion_received_at, OLD.outcome, OLD.consistency, OLD.batch_count,
            OLD.object_count, OLD.relationship_count, OLD.finished_at)
           OR (NEW.status = 'COMPLETING' AND NEW.completion_document IS DISTINCT FROM OLD.completion_document) THEN
            RAISE EXCEPTION 'the received completion of observation run % cannot change', OLD.run_id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        -- One attempt at a time, and none is taken back. Without a new attempt, the next one may only be put
        -- off, and only after a first. Closing begins no attempt; publishing needs one.
        IF NEW.publication_attempts IS NULL
           OR (NEW.status = 'COMPLETING' AND NEW.publication_attempts <> OLD.publication_attempts + 1
               AND NOT (NEW.publication_attempts = OLD.publication_attempts AND OLD.publication_attempts > 0
                        AND NEW.publication_due_at > OLD.publication_due_at))
           OR (NEW.status <> 'COMPLETING' AND NEW.publication_attempts <> OLD.publication_attempts)
           OR (NEW.status = 'PUBLISHED' AND NEW.publication_attempts < 1) THEN
            RAISE EXCEPTION 'the publication attempts of observation run % cannot change like this', OLD.run_id
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;
    IF NEW.status = 'ABANDONED' AND NEW.close_reason IS NULL THEN
        RAISE EXCEPTION 'observation run % cannot be abandoned without a reason', OLD.run_id
            USING ERRCODE = 'check_violation';
    END IF;
    -- An explicit abandonment names its evidence (V6, unchanged).
    IF NEW.close_event_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM identivyr.ledger_event e
            WHERE e.event_id = NEW.close_event_id AND e.event_type = 'admin.observation_run.abandon'
              AND e.outcome = 'SUCCESS' AND e.target_type = 'observation_run' AND e.target_id = NEW.run_id::text
              AND e.actor_id = NEW.closed_by) THEN
        RAISE EXCEPTION 'observation run % cannot be abandoned explicitly without its ledger event', OLD.run_id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION observation_run_guard() FROM PUBLIC;

-- --- Deliveries end with the receipt -------------------------------------------------------------

-- A batch belongs to an OPEN run. The application checks it under the run's lock; this makes the database
-- refuse a new batch after the receipt whatever the application does. FOR SHARE waits for a receipt in
-- progress and then reads the state it left.
--
-- It covers batches, not their observations: the runtime role can still insert an observation into a batch
-- that exists. The application never does. If it happened, the publication would find another number of
-- observations than the completion reports, and fail without publishing anything.
CREATE FUNCTION observation_batch_needs_open_run() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM 1 FROM identivyr.observation_run r WHERE r.run_id = NEW.run_id AND r.status = 'OPEN' FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'observation run % accepts no more batches', NEW.run_id USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION observation_batch_needs_open_run() FROM PUBLIC;
CREATE TRIGGER observation_batch_needs_open_run BEFORE INSERT ON observation_batch
    FOR EACH ROW EXECUTE FUNCTION observation_batch_needs_open_run();

-- --- Privileges ----------------------------------------------------------------------------------

GRANT UPDATE (completion_document, completion_received_at, publication_attempts, publication_due_at)
    ON TABLE observation_run TO identivyr_app;
