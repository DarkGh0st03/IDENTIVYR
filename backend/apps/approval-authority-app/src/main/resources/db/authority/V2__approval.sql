-- Operations, decisions and attempts of the Approval Authority (ADR-052).
--
-- The application checks every rule before it writes. The constraints and triggers below check again the rules whose
-- violation would give a grant that nobody approved, so that a mistake in the application is refused by the database:
--   * the document never changes, and its digest is that of its bytes;
--   * the requester never approves; only the requester confirms;
--   * an operation becomes APPROVED only with both decisions stored;
--   * an attempt needs an approved, unexpired operation, no halt, no other open attempt, and a number within the limit;
--   * decisions, attempts and checkpoints are never deleted, and what they recorded is never changed.
-- They do not protect from whoever controls the database server.

-- What the core said was the last event of its ledger. Append-only, always forward: a core that later presents a
-- shorter or different history contradicts a value it cannot change here.
CREATE TABLE core_checkpoint (
    sequence    bigint      NOT NULL,
    hash        bytea       NOT NULL,
    recorded_at timestamptz NOT NULL,
    CONSTRAINT core_checkpoint_pk PRIMARY KEY (sequence),
    -- 2^53-1: a decision records this number in the ledger, which holds no larger one.
    CONSTRAINT core_checkpoint_sequence_ck CHECK (sequence BETWEEN 1 AND 9007199254740991),
    CONSTRAINT core_checkpoint_hash_ck CHECK (octet_length(hash) = 32)
);

CREATE TABLE operation (
    operation_id        uuid        NOT NULL,
    document            bytea       NOT NULL,
    digest              text        NOT NULL,
    requester           text        NOT NULL,
    executor            text        NOT NULL,
    expires_at          timestamptz NOT NULL,
    max_attempts        smallint    NOT NULL,
    -- The core's own analysis: shown as indicative, decides nothing.
    impact              text        NOT NULL,
    submitted_at        timestamptz NOT NULL,
    state               text        NOT NULL,
    approval_expires_at timestamptz,
    CONSTRAINT operation_pk PRIMARY KEY (operation_id),
    CONSTRAINT operation_document_ck CHECK (octet_length(document) BETWEEN 2 AND 8192),
    CONSTRAINT operation_digest_ck CHECK (digest = encode(sha256(document), 'hex')),
    CONSTRAINT operation_max_attempts_ck CHECK (max_attempts BETWEEN 1 AND 10),
    CONSTRAINT operation_impact_ck CHECK (length(impact) <= 4000),
    CONSTRAINT operation_state_ck CHECK (state IN
        ('AWAITING_REQUESTER', 'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'WITHDRAWN', 'REVOKED', 'CONCLUDED')),
    -- An approval always ends, and never after the operation. It is kept after a revocation or a conclusion.
    CONSTRAINT operation_approval_ck CHECK (
        CASE WHEN state IN ('APPROVED', 'REVOKED', 'CONCLUDED')
             THEN approval_expires_at IS NOT NULL AND approval_expires_at <= expires_at
             ELSE approval_expires_at IS NULL END)
);
CREATE INDEX operation_open_ix ON operation (submitted_at) WHERE state IN ('AWAITING_REQUESTER', 'PENDING_APPROVAL', 'APPROVED');

CREATE TABLE decision (
    operation_id  uuid        NOT NULL,
    kind          text        NOT NULL,
    actor_id      text        NOT NULL,
    actor_name    text        NOT NULL,
    -- When the person last authenticated with MFA, from the identity provider.
    auth_time     timestamptz NOT NULL,
    digest        text        NOT NULL,
    core_sequence bigint      NOT NULL,
    core_hash     bytea       NOT NULL,
    decided_at    timestamptz NOT NULL,
    CONSTRAINT decision_pk PRIMARY KEY (operation_id, kind),
    CONSTRAINT decision_operation_fk FOREIGN KEY (operation_id) REFERENCES operation,
    CONSTRAINT decision_checkpoint_fk FOREIGN KEY (core_sequence) REFERENCES core_checkpoint,
    CONSTRAINT decision_kind_ck CHECK (kind IN ('CONFIRMED', 'APPROVED', 'REJECTED', 'WITHDRAWN', 'REVOKED')),
    CONSTRAINT decision_actor_ck CHECK (length(actor_id) BETWEEN 1 AND 64 AND length(actor_name) BETWEEN 1 AND 64)
);

CREATE TABLE attempt (
    operation_id uuid        NOT NULL,
    number       smallint    NOT NULL,
    grant_id     uuid        NOT NULL,
    issued_at    timestamptz NOT NULL,
    expires_at   timestamptz NOT NULL,
    outcome      text,
    reported_at  timestamptz,
    CONSTRAINT attempt_pk PRIMARY KEY (operation_id, number),
    CONSTRAINT attempt_grant_uk UNIQUE (grant_id),
    CONSTRAINT attempt_operation_fk FOREIGN KEY (operation_id) REFERENCES operation,
    CONSTRAINT attempt_time_ck CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '60 seconds'),
    CONSTRAINT attempt_outcome_ck CHECK (outcome IN
        ('APPLIED', 'FOUND_ABSENT', 'PRECONDITION_CHANGED', 'NOT_APPLIED', 'REFUSED', 'UNKNOWN')),
    CONSTRAINT attempt_report_ck CHECK ((outcome IS NULL) = (reported_at IS NULL))
);
-- At most one attempt whose effect is not known: no grant is issued before the outcome of the one before is
-- reported. A grant reported as NOT_APPLIED still verifies until it expires: that each is used once is for the executor.
CREATE UNIQUE INDEX attempt_open_uk ON attempt (operation_id) WHERE outcome IS NULL OR outcome = 'UNKNOWN';

-- The general halt. One row.
CREATE TABLE control (
    id         smallint    NOT NULL,
    halted     boolean     NOT NULL,
    changed_by text        NOT NULL,
    changed_at timestamptz NOT NULL,
    CONSTRAINT control_pk PRIMARY KEY (id),
    CONSTRAINT control_singleton_ck CHECK (id = 1)
);
INSERT INTO control (id, halted, changed_by, changed_at) VALUES (1, false, 'installation', now());

CREATE FUNCTION core_checkpoint_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM approval.core_checkpoint c WHERE c.sequence >= NEW.sequence) THEN
        RAISE EXCEPTION 'checkpoint % does not follow the last one', NEW.sequence USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION operation_insert_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.state <> 'AWAITING_REQUESTER' THEN
        RAISE EXCEPTION 'an operation starts by awaiting its requester' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION operation_update_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (NEW.operation_id, NEW.document, NEW.digest, NEW.requester, NEW.executor, NEW.expires_at, NEW.max_attempts, NEW.impact, NEW.submitted_at)
       IS DISTINCT FROM
       (OLD.operation_id, OLD.document, OLD.digest, OLD.requester, OLD.executor, OLD.expires_at, OLD.max_attempts, OLD.impact, OLD.submitted_at) THEN
        RAISE EXCEPTION 'a submitted operation never changes' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (OLD.state, NEW.state) NOT IN (
        ('AWAITING_REQUESTER', 'PENDING_APPROVAL'), ('AWAITING_REQUESTER', 'WITHDRAWN'),
        ('PENDING_APPROVAL', 'APPROVED'), ('PENDING_APPROVAL', 'REJECTED'), ('PENDING_APPROVAL', 'WITHDRAWN'),
        ('APPROVED', 'REVOKED'), ('APPROVED', 'CONCLUDED'), ('REVOKED', 'CONCLUDED')) THEN
        RAISE EXCEPTION 'operation state % cannot become %', OLD.state, NEW.state USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.approval_expires_at IS NOT NULL AND NEW.approval_expires_at IS DISTINCT FROM OLD.approval_expires_at THEN
        RAISE EXCEPTION 'an approval is never extended' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM approval.decision d WHERE d.operation_id = NEW.operation_id AND d.kind =
           CASE NEW.state WHEN 'PENDING_APPROVAL' THEN 'CONFIRMED' ELSE NEW.state END) AND NEW.state <> 'CONCLUDED' THEN
        RAISE EXCEPTION 'operation state % needs its decision', NEW.state USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION decision_insert_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    op record;
BEGIN
    SELECT o.digest, o.requester, o.state INTO op FROM approval.operation o WHERE o.operation_id = NEW.operation_id FOR UPDATE;
    IF NOT FOUND OR NEW.digest <> op.digest THEN
        RAISE EXCEPTION 'a decision is about the exact operation submitted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.kind IN ('CONFIRMED', 'WITHDRAWN') AND NEW.actor_id <> op.requester THEN
        RAISE EXCEPTION 'only the requester confirms or withdraws' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.kind = 'APPROVED' AND NEW.actor_id = op.requester THEN
        RAISE EXCEPTION 'the requester never approves' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM approval.core_checkpoint c WHERE c.sequence = NEW.core_sequence AND c.hash = NEW.core_hash) THEN
        RAISE EXCEPTION 'a decision names a recorded checkpoint' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION attempt_insert_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    op record;
    previous bigint;
BEGIN
    SELECT o.state, o.approval_expires_at, o.max_attempts INTO op
      FROM approval.operation o WHERE o.operation_id = NEW.operation_id FOR UPDATE;
    SELECT count(*) INTO previous FROM approval.attempt a WHERE a.operation_id = NEW.operation_id;
    IF op.state IS DISTINCT FROM 'APPROVED' OR NEW.expires_at > op.approval_expires_at THEN
        RAISE EXCEPTION 'an attempt needs a valid approval' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.number <> previous + 1 OR NEW.number > op.max_attempts OR NEW.outcome IS NOT NULL THEN
        RAISE EXCEPTION 'attempt % is not the next one allowed', NEW.number USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (SELECT c.halted FROM approval.control c WHERE c.id = 1) IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'grants are halted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION attempt_update_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (NEW.operation_id, NEW.number, NEW.grant_id, NEW.issued_at, NEW.expires_at)
       IS DISTINCT FROM (OLD.operation_id, OLD.number, OLD.grant_id, OLD.issued_at, OLD.expires_at)
       OR NEW.outcome IS NULL OR (OLD.outcome IS NOT NULL AND (OLD.outcome <> 'UNKNOWN' OR NEW.outcome = 'UNKNOWN')) THEN
        RAISE EXCEPTION 'a reported outcome never changes, unless it was unknown' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION approval_reject_modification() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION '% on % is not allowed', TG_OP, TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER core_checkpoint_insert BEFORE INSERT ON core_checkpoint FOR EACH ROW EXECUTE FUNCTION core_checkpoint_guard();
CREATE TRIGGER core_checkpoint_fixed BEFORE UPDATE OR DELETE ON core_checkpoint FOR EACH ROW EXECUTE FUNCTION approval_reject_modification();
CREATE TRIGGER operation_insert BEFORE INSERT ON operation FOR EACH ROW EXECUTE FUNCTION operation_insert_guard();
CREATE TRIGGER operation_update BEFORE UPDATE ON operation FOR EACH ROW EXECUTE FUNCTION operation_update_guard();
CREATE TRIGGER operation_fixed BEFORE DELETE ON operation FOR EACH ROW EXECUTE FUNCTION approval_reject_modification();
CREATE TRIGGER decision_insert BEFORE INSERT ON decision FOR EACH ROW EXECUTE FUNCTION decision_insert_guard();
CREATE TRIGGER decision_fixed BEFORE UPDATE OR DELETE ON decision FOR EACH ROW EXECUTE FUNCTION approval_reject_modification();
CREATE TRIGGER attempt_insert BEFORE INSERT ON attempt FOR EACH ROW EXECUTE FUNCTION attempt_insert_guard();
CREATE TRIGGER attempt_update BEFORE UPDATE ON attempt FOR EACH ROW EXECUTE FUNCTION attempt_update_guard();
CREATE TRIGGER attempt_fixed BEFORE DELETE ON attempt FOR EACH ROW EXECUTE FUNCTION approval_reject_modification();

REVOKE ALL ON TABLE core_checkpoint, operation, decision, attempt, control FROM PUBLIC;
REVOKE ALL ON FUNCTION core_checkpoint_guard(), operation_insert_guard(), operation_update_guard(), decision_insert_guard(),
    attempt_insert_guard(), attempt_update_guard(), approval_reject_modification() FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE core_checkpoint, operation, decision, attempt TO approval_app;
GRANT UPDATE (state, approval_expires_at) ON TABLE operation TO approval_app;
GRANT UPDATE (outcome, reported_at) ON TABLE attempt TO approval_app;
GRANT SELECT, UPDATE (halted, changed_by, changed_at) ON TABLE control TO approval_app;
