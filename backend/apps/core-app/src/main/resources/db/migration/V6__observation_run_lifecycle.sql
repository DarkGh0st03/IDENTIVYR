-- Observation run lifecycle (M1.4a). Decisions: ADR-040 §7 (accepted at M1.3 closure), ADR-041.
--
-- Applied by identivyr_migrator acting as identivyr_owner, like V1 to V5, which are unchanged.
--
-- Run lifecycle, from V6:
--
--   OPEN -> PUBLISHED   completion accepted; outcome COMPLETE or PARTIAL; the only state that publishes
--   OPEN -> FAILED      completion accepted; outcome FAILED (the source side failed); publishes nothing
--   OPEN -> REJECTED    completion refused, after every other check passed, for a source-identity reason
--                       only: SOURCE_IDENTITY_MISMATCH (the policy pin), SOURCE_IDENTITY_CHANGED (the
--                       source binding) or SOURCE_IDENTITY_ABSENT (no identity reported where one is
--                       required); publishes nothing
--   OPEN -> ABANDONED   STALE (by the next start, once the run is older than the configured idle time)
--                       or EXPLICIT (by an administrator, recorded in the evidence ledger in the same
--                       transaction); publishes nothing
--
-- Closed runs are immutable (the guard trigger, unchanged in that respect). An authorization refusal
-- never changes a run: it is not a transition.
--
-- No stored row is changed. Runs abandoned before V6 keep close_reason NULL ("not recorded"; every
-- abandonment before V6 was automatic). From V6 the guard requires a reason on every new abandonment.

-- --- Lifecycle evidence --------------------------------------------------------------------------

ALTER TABLE observation_run
    ADD COLUMN close_reason             text,
    ADD COLUMN claimed_source_identity  text,
    ADD COLUMN expected_source_identity text,
    ADD COLUMN rejection_basis          text,
    ADD COLUMN closed_by                text,
    ADD COLUMN close_event_id           uuid;

COMMENT ON COLUMN observation_run.close_reason IS
    'Why a REJECTED or ABANDONED run was closed (V6). NULL for other states, and for runs abandoned before V6.';
COMMENT ON COLUMN observation_run.claimed_source_identity IS
    'REJECTED only: the source identity the read plane reported (a claim, not verified). Never used as a binding.';
COMMENT ON COLUMN observation_run.expected_source_identity IS
    'REJECTED only: the identity the core expected (policy pin, or the identity the source is bound to).';
COMMENT ON COLUMN observation_run.rejection_basis IS
    'REJECTED only: the expectation that refused the run, POLICY_PIN (answered source-identity-mismatch) or '
    'SOURCE_BINDING (answered source-identity-changed). A repeated identical completion is answered from it, '
    'never from the policy in force at the retry; it distinguishes the two origins of SOURCE_IDENTITY_ABSENT.';
COMMENT ON COLUMN observation_run.closed_by IS
    'ABANDONED with EXPLICIT only: the administrator (token subject) who abandoned the run.';
COMMENT ON COLUMN observation_run.close_event_id IS
    'ABANDONED with EXPLICIT only: the evidence-ledger event recording the abandonment (same transaction; checked by the guard).';

ALTER TABLE observation_run
    ADD CONSTRAINT observation_run_claimed_identity_ck CHECK (
        claimed_source_identity IS NULL OR claimed_source_identity ~ '^[0-9A-Za-z][0-9A-Za-z.:_-]{0,127}$'),
    ADD CONSTRAINT observation_run_expected_identity_ck CHECK (
        expected_source_identity IS NULL OR expected_source_identity ~ '^[0-9A-Za-z][0-9A-Za-z.:_-]{0,127}$'),
    ADD CONSTRAINT observation_run_rejection_basis_ck CHECK (
        rejection_basis IS NULL OR rejection_basis IN ('POLICY_PIN', 'SOURCE_BINDING')),
    ADD CONSTRAINT observation_run_closed_by_ck CHECK (closed_by IS NULL OR closed_by ~ '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,254}$');

ALTER TABLE observation_run DROP CONSTRAINT observation_run_status_ck;
ALTER TABLE observation_run ADD CONSTRAINT observation_run_status_ck
    CHECK (status IN ('OPEN', 'PUBLISHED', 'FAILED', 'REJECTED', 'ABANDONED'));

-- Each status has exactly the fields it needs (V2's rule, extended). Written so that no branch can
-- evaluate to UNKNOWN.
ALTER TABLE observation_run DROP CONSTRAINT observation_run_lifecycle_ck;
ALTER TABLE observation_run ADD CONSTRAINT observation_run_lifecycle_ck CHECK (
    (status = 'OPEN' AND outcome IS NULL AND consistency IS NULL AND closed_at IS NULL AND completion_digest IS NULL
        AND next_cursor IS NULL AND close_reason IS NULL AND claimed_source_identity IS NULL
        AND expected_source_identity IS NULL AND closed_by IS NULL AND close_event_id IS NULL
        AND rejection_basis IS NULL)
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
    -- The reported outcome, consistency and counts are kept as claims; source_identity stays NULL, so a
    -- rejected run can never bind a source (the binding reads PUBLISHED runs only, as before).
    OR (status = 'REJECTED' AND outcome IS NOT NULL AND consistency IS NOT NULL AND closed_at IS NOT NULL
        AND completion_digest IS NOT NULL AND next_cursor IS NULL AND batch_count IS NOT NULL
        AND object_count IS NOT NULL AND relationship_count IS NOT NULL AND finished_at IS NOT NULL
        AND source_identity IS NULL AND expected_source_identity IS NOT NULL
        AND closed_by IS NULL AND close_event_id IS NULL AND close_reason IS NOT NULL
        AND rejection_basis IS NOT NULL
        -- The reason and the basis agree: a mismatch is the pin's, a change the binding's; an absent
        -- identity can be refused by either, and the basis says which (R01 of the M1.4a review).
        AND ((close_reason = 'SOURCE_IDENTITY_MISMATCH' AND rejection_basis = 'POLICY_PIN'
                  AND claimed_source_identity IS NOT NULL)
             OR (close_reason = 'SOURCE_IDENTITY_CHANGED' AND rejection_basis = 'SOURCE_BINDING'
                  AND claimed_source_identity IS NOT NULL)
             OR (close_reason = 'SOURCE_IDENTITY_ABSENT' AND claimed_source_identity IS NULL))));

-- Lifecycle and source-history queries (M1.4b): the runs of a source by state, latest first.
CREATE INDEX observation_run_by_source_status ON observation_run (source_system, status, started_at DESC);

-- --- Transitions ---------------------------------------------------------------------------------

-- V3's guard, extended: a closed run never changes; identity fields never change; and, from V6, every
-- transition out of OPEN records its reason where the state has one.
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
    IF NEW.status = 'ABANDONED' AND NEW.close_reason IS NULL THEN
        RAISE EXCEPTION 'observation run % cannot be abandoned without a reason', OLD.run_id
            USING ERRCODE = 'check_violation';
    END IF;
    -- An explicit abandonment names its evidence: an event already in the ledger, in this transaction
    -- or before, that records the successful abandonment of this very run. (Not a foreign key: the
    -- ledger stays a table nothing else constrains, so its integrity checks are unchanged.)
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

-- --- Publication only from published runs --------------------------------------------------------

-- Published knowledge (and coverage, which a consumer reads as evidence of what was looked at) may
-- only come from a run that is PUBLISHED (coverage: PUBLISHED or FAILED) when the transaction commits.
-- Every run reference of these rows is checked: source_object and source_relationship (last_run_id and
-- presence_run_id on insert and update; first_run_id on insert, since V2's guards never let it change),
-- source_object_version (run_id) and observation_coverage (run_id), both append-only since V2. The staging
-- tables (batches, observations) and observation_problem are not published knowledge and are not
-- constrained: a FAILED or REJECTED run keeps its problems and its staged observations as history.
-- The publication transaction writes these rows and closes its run in one transaction, so the check is
-- deferred to commit: a FAILED, REJECTED or ABANDONED run, or one left OPEN, cannot have published
-- anything, whatever the application does.
CREATE FUNCTION observation_published_by_published_run() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    run_ids uuid[];
    allowed text[] := ARRAY['PUBLISHED'];
BEGIN
    -- Each table is read through its own row type: a field another table lacks is never referenced.
    IF TG_TABLE_NAME IN ('source_object', 'source_relationship') THEN
        run_ids := ARRAY[(to_jsonb(NEW) ->> 'last_run_id')::uuid, (to_jsonb(NEW) ->> 'presence_run_id')::uuid];
        IF TG_OP = 'INSERT' THEN
            run_ids := run_ids || (to_jsonb(NEW) ->> 'first_run_id')::uuid;
        END IF;
    ELSE
        run_ids := ARRAY[(to_jsonb(NEW) ->> 'run_id')::uuid];
    END IF;
    IF TG_TABLE_NAME = 'observation_coverage' THEN
        allowed := ARRAY['PUBLISHED', 'FAILED'];
    END IF;
    IF EXISTS (SELECT 1 FROM unnest(run_ids) AS r(run_id)
               LEFT JOIN identivyr.observation_run run ON run.run_id = r.run_id
               WHERE run.run_id IS NULL OR NOT (run.status = ANY (allowed))) THEN
        RAISE EXCEPTION 'only a published run publishes (%)', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION observation_published_by_published_run() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER source_object_published_by_published_run AFTER INSERT OR UPDATE ON source_object
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION observation_published_by_published_run();
CREATE CONSTRAINT TRIGGER source_relationship_published_by_published_run AFTER INSERT OR UPDATE ON source_relationship
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION observation_published_by_published_run();
CREATE CONSTRAINT TRIGGER source_object_version_published_by_published_run AFTER INSERT ON source_object_version
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION observation_published_by_published_run();
CREATE CONSTRAINT TRIGGER observation_coverage_published_by_closed_run AFTER INSERT ON observation_coverage
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION observation_published_by_published_run();

-- --- Privileges ----------------------------------------------------------------------------------

-- The runtime may set the new lifecycle columns, and nothing else changes: no DELETE, no other UPDATE.
GRANT UPDATE (close_reason, claimed_source_identity, expected_source_identity, rejection_basis, closed_by, close_event_id)
    ON TABLE observation_run TO identivyr_app;
