-- Evidence ledger of the Approval Authority (ADR-052 §7): the schema of the core's V1__evidence_ledger.sql (ADR-035),
-- in the authority's own database, with its own roles. The event encoding and the verifier are those of the module evidence.
-- Evidence and audit ledger v0 (M0.3). Decisions: ADR-035
--
-- Applied by approval_migrator acting as approval_owner (Flyway initSql: SET ROLE approval_owner),
-- so every object below is owned by approval_owner. The runtime role approval_app receives SELECT
-- and INSERT on the ledger only.
--
-- Defence in depth for append-only behaviour:
--   1. privileges: approval_app has no UPDATE, DELETE, TRUNCATE, REFERENCES or TRIGGER privilege;
--   2. triggers: UPDATE, DELETE and TRUNCATE are rejected for every role, including the owner;
--   3. the append triggers accept an event only at the next sequence and linked to the head's hash,
--      and advance the head only for an event that is actually stored (BEFORE INSERT validates,
--      AFTER INSERT advances; review correction R01). One event per INSERT statement: a statement
--      that would extend the chain by more than one event is rejected;
--   4. the hash chain, verified by the application, detects changes made by anyone who bypassed 1-3
--      (a superuser), within the limits stated in ADR-035.

CREATE TABLE ledger_event (
    sequence          bigint      NOT NULL,
    event_id          uuid        NOT NULL,
    record_class      text        NOT NULL,
    event_type        text        NOT NULL,
    schema_version    integer     NOT NULL,
    occurred_at       timestamptz NOT NULL,
    actor_type        text        NOT NULL,
    actor_id          text        NOT NULL,
    correlation_id    text        NOT NULL,
    source_component  text        NOT NULL,
    source_channel    text        NOT NULL,
    target_type       text,
    target_id         text,
    outcome           text        NOT NULL,
    payload           text        NOT NULL,
    related_event_ids uuid[]      NOT NULL DEFAULT '{}',
    hash_version      smallint    NOT NULL,
    prev_hash         bytea       NOT NULL,
    hash              bytea       NOT NULL,
    CONSTRAINT ledger_event_pk PRIMARY KEY (sequence),
    CONSTRAINT ledger_event_event_id_uk UNIQUE (event_id),
    CONSTRAINT ledger_event_sequence_ck CHECK (sequence >= 1),
    CONSTRAINT ledger_event_record_class_ck CHECK (record_class IN ('AUDIT', 'EVIDENCE')),
    CONSTRAINT ledger_event_event_type_ck
        CHECK (length(event_type) <= 128 AND event_type ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$'),
    CONSTRAINT ledger_event_schema_version_ck CHECK (schema_version BETWEEN 1 AND 32767),
    CONSTRAINT ledger_event_actor_type_ck CHECK (actor_type IN ('HUMAN', 'NON_HUMAN', 'SYSTEM')),
    CONSTRAINT ledger_event_actor_id_ck CHECK (length(actor_id) BETWEEN 1 AND 256),
    CONSTRAINT ledger_event_correlation_id_ck CHECK (correlation_id ~ '^[A-Za-z0-9._:-]{1,64}$'),
    CONSTRAINT ledger_event_source_component_ck CHECK (source_component ~ '^[a-z][a-z0-9-]{0,63}$'),
    CONSTRAINT ledger_event_source_channel_ck CHECK (source_channel ~ '^[a-z][a-z0-9_.:-]{0,127}$'),
    -- Both absent, or both present and valid. Written so that it can never evaluate to UNKNOWN
    -- (a CHECK passes on UNKNOWN), whichever field is NULL (review correction R02).
    CONSTRAINT ledger_event_target_ck CHECK (
        (target_type IS NULL AND target_id IS NULL)
        OR (target_type IS NOT NULL AND target_id IS NOT NULL
            AND target_type ~ '^[a-z][a-z0-9_]{0,63}$' AND length(target_id) BETWEEN 1 AND 256)),
    CONSTRAINT ledger_event_outcome_ck CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILURE')),
    CONSTRAINT ledger_event_payload_ck CHECK (octet_length(payload) <= 16384 AND left(payload, 1) = '{'),
    CONSTRAINT ledger_event_related_ck CHECK (cardinality(related_event_ids) <= 16),
    CONSTRAINT ledger_event_hash_version_ck CHECK (hash_version = 1),
    CONSTRAINT ledger_event_prev_hash_ck CHECK (octet_length(prev_hash) = 32),
    CONSTRAINT ledger_event_hash_ck CHECK (octet_length(hash) = 32)
);

COMMENT ON TABLE ledger_event IS
    'Append-only evidence and audit ledger (ADR-035). Hash input encoding: io.identivyr.evidence.LedgerHashing.';

-- The ledger's own record of its last event. Exactly one row; changed only by the append trigger.
CREATE TABLE ledger_head (
    id            smallint NOT NULL,
    last_sequence bigint   NOT NULL,
    last_hash     bytea    NOT NULL,
    CONSTRAINT ledger_head_pk PRIMARY KEY (id),
    CONSTRAINT ledger_head_singleton_ck CHECK (id = 1),
    CONSTRAINT ledger_head_sequence_ck CHECK (last_sequence >= 0),
    CONSTRAINT ledger_head_hash_ck CHECK (octet_length(last_hash) = 32)
);

INSERT INTO ledger_head (id, last_sequence, last_hash) VALUES (1, 0, decode(repeat('00', 32), 'hex'));

-- BEFORE INSERT, for every row, as the owner (SECURITY DEFINER), so the runtime role needs no
-- privilege on the head. Serializes appends on the head row (the lock is held until the transaction
-- ends), accepts only the next sequence linked to the head's hash, and checks that related events
-- exist. It does NOT advance the head: a BEFORE trigger also runs for a row that is then not stored
-- (INSERT ... ON CONFLICT DO NOTHING skips it after this trigger), so advancing here could move the
-- head past an event that does not exist (review correction R01).
CREATE FUNCTION ledger_event_append_guard() RETURNS trigger
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    head_sequence bigint;
    head_hash     bytea;
    missing       bigint;
BEGIN
    SELECT h.last_sequence, h.last_hash INTO head_sequence, head_hash
      FROM approval.ledger_head h WHERE h.id = 1 FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger append rejected: the ledger head is missing' USING ERRCODE = 'data_corrupted';
    END IF;
    IF NEW.sequence IS DISTINCT FROM head_sequence + 1 THEN
        RAISE EXCEPTION 'ledger append rejected: sequence % does not follow the head (%)', NEW.sequence, head_sequence
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.prev_hash IS DISTINCT FROM head_hash THEN
        RAISE EXCEPTION 'ledger append rejected: previous hash of sequence % does not match the head', NEW.sequence
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF cardinality(NEW.related_event_ids) > 0 THEN
        SELECT count(*) INTO missing
          FROM unnest(NEW.related_event_ids) AS r(event_id)
         WHERE NOT EXISTS (SELECT 1 FROM approval.ledger_event e WHERE e.event_id = r.event_id);
        IF missing > 0 THEN
            RAISE EXCEPTION 'ledger append rejected: % related event(s) of sequence % do not exist', missing, NEW.sequence
                USING ERRCODE = 'foreign_key_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

-- AFTER INSERT, for every row that was actually stored (PostgreSQL does not fire AFTER INSERT row
-- triggers for rows skipped by ON CONFLICT DO NOTHING). Advances the head to the stored event, only
-- if the head still names its predecessor; the head row is already locked by the BEFORE trigger.
-- Row-level AFTER triggers run at the end of the statement, so in a multi-row INSERT every row's
-- BEFORE check sees the head as it was before the statement: only one row can continue the chain,
-- and any other row is rejected (or skipped by ON CONFLICT) without moving the head.
CREATE FUNCTION ledger_event_advance_head() RETURNS trigger
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE approval.ledger_head
       SET last_sequence = NEW.sequence, last_hash = NEW.hash
     WHERE id = 1 AND last_sequence = NEW.sequence - 1 AND last_hash = NEW.prev_hash;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ledger append rejected: the head no longer names the predecessor of sequence %', NEW.sequence
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION ledger_reject_modification() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'the ledger is append-only: % on %.% is not allowed', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$;

-- The head may change only from inside the append triggers (trigger depth > 1).
CREATE FUNCTION ledger_head_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND pg_trigger_depth() > 1 THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'the ledger head changes only with an append: % on %.% is not allowed', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER ledger_event_append BEFORE INSERT ON ledger_event
    FOR EACH ROW EXECUTE FUNCTION ledger_event_append_guard();
CREATE TRIGGER ledger_event_advance_head AFTER INSERT ON ledger_event
    FOR EACH ROW EXECUTE FUNCTION ledger_event_advance_head();
CREATE TRIGGER ledger_event_no_update_or_delete BEFORE UPDATE OR DELETE ON ledger_event
    FOR EACH ROW EXECUTE FUNCTION ledger_reject_modification();
CREATE TRIGGER ledger_event_no_truncate BEFORE TRUNCATE ON ledger_event
    FOR EACH STATEMENT EXECUTE FUNCTION ledger_reject_modification();
CREATE TRIGGER ledger_head_no_direct_change BEFORE INSERT OR UPDATE OR DELETE ON ledger_head
    FOR EACH ROW EXECUTE FUNCTION ledger_head_guard();
CREATE TRIGGER ledger_head_no_truncate BEFORE TRUNCATE ON ledger_head
    FOR EACH STATEMENT EXECUTE FUNCTION ledger_reject_modification();

-- Privileges: nothing for PUBLIC; the runtime reads and appends, nothing more.
REVOKE ALL ON TABLE ledger_event, ledger_head FROM PUBLIC;
REVOKE ALL ON FUNCTION ledger_event_append_guard(), ledger_event_advance_head(), ledger_reject_modification(),
    ledger_head_guard() FROM PUBLIC;
GRANT USAGE ON SCHEMA approval TO approval_app;
GRANT SELECT, INSERT ON TABLE ledger_event TO approval_app;
GRANT SELECT ON TABLE ledger_head TO approval_app;
-- The runtime validates, at startup, that the schema is at the expected version (it never migrates).
GRANT SELECT ON TABLE flyway_schema_history TO approval_app;
