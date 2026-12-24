-- Remediations: what the core proposed, how each one went, and the evidence of its verification (M4-C, ADR-054).
--
-- Applied by identivyr_migrator acting as identivyr_owner, like V1 to V9, which are unchanged. No other table is
-- changed or referenced, except that every state names the ledger event appended with it.
--
-- The core keeps a copy. Who approved is known by the Approval Authority, what was attempted by the executor: nothing
-- here can approve or start anything.
--
--   PROPOSED -> SUBMITTED   the authority holds the document
--   SUBMITTED -> SUBMITTED  the authority reports another state or another attempt
--   SUBMITTED -> VERIFYING  the executor reported that the binding is gone, which is not yet a result
--   any -> CLOSED           with a conclusion; VERIFIED, NOT_SATISFIED, PARTIALLY_VERIFIED and UNKNOWN only from VERIFYING
--
-- The current state is the last event. Events, documents and answers are never changed or deleted.

CREATE TABLE remediation (
    operation_id      uuid        NOT NULL,
    finding_key       text        NOT NULL,
    finding_condition text        NOT NULL,
    source_system     text        NOT NULL,
    binding_uid       text        NOT NULL,
    document          text        NOT NULL,
    digest            text        NOT NULL,
    impact            text        NOT NULL,
    requester         text        NOT NULL,
    -- What the cluster will be asked after the change, from the role as observed before it.
    questions         text        NOT NULL,
    question_gaps     text[]      NOT NULL,
    rules_digest      text,
    observation_run   uuid        NOT NULL,
    proposed_at       timestamptz NOT NULL,
    closed_at         timestamptz,
    CONSTRAINT remediation_pk PRIMARY KEY (operation_id),
    CONSTRAINT remediation_finding_key_ck CHECK (finding_key ~ '^G0[1-5]:[0-9a-f]{64}$'),
    CONSTRAINT remediation_finding_condition_ck CHECK (finding_condition ~ '^[A-Z][A-Z_]{0,63}$'),
    CONSTRAINT remediation_document_ck CHECK (octet_length(document) BETWEEN 2 AND 8192),
    -- The digest is of this very document: neither can be stored with another.
    CONSTRAINT remediation_digest_ck CHECK (digest = encode(sha256(convert_to(document, 'UTF8')), 'hex')),
    CONSTRAINT remediation_impact_ck CHECK (length(impact) <= 4000),
    CONSTRAINT remediation_questions_ck CHECK (left(questions, 1) = '[' AND octet_length(questions) <= 131072),
    CONSTRAINT remediation_question_gaps_ck CHECK (cardinality(question_gaps) <= 16),
    CONSTRAINT remediation_rules_digest_ck CHECK (rules_digest IS NULL OR rules_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT remediation_closed_at_ck CHECK (closed_at IS NULL OR closed_at >= proposed_at)
);

-- One open remediation for a binding, whoever asks and however often.
CREATE UNIQUE INDEX remediation_one_open_per_binding ON remediation (source_system, binding_uid) WHERE closed_at IS NULL;
CREATE INDEX remediation_by_time ON remediation (proposed_at DESC, operation_id);

CREATE TABLE remediation_event (
    operation_id    uuid        NOT NULL,
    number          integer     NOT NULL,
    state           text        NOT NULL,
    conclusion      text,
    -- As the authority reported them.
    authority_state text,
    attempt         integer,
    attempt_outcome text,
    reported_at     timestamptz,
    detail          text,
    -- The conditions of a verification and what they rest on.
    evidence        text,
    occurred_at     timestamptz NOT NULL,
    ledger_event_id uuid        NOT NULL,
    CONSTRAINT remediation_event_pk PRIMARY KEY (operation_id, number),
    CONSTRAINT remediation_event_ledger_uk UNIQUE (ledger_event_id),
    CONSTRAINT remediation_event_operation_fk FOREIGN KEY (operation_id) REFERENCES remediation (operation_id),
    CONSTRAINT remediation_event_number_ck CHECK (number >= 1),
    CONSTRAINT remediation_event_state_ck CHECK (state IN ('PROPOSED', 'SUBMITTED', 'VERIFYING', 'CLOSED')),
    CONSTRAINT remediation_event_conclusion_ck CHECK (
        (state = 'CLOSED' AND conclusion IS NOT NULL AND conclusion IN
            ('NOT_ACCEPTED', 'NOT_CHANGED', 'VERIFIED', 'NOT_SATISFIED', 'PARTIALLY_VERIFIED', 'UNKNOWN'))
        OR (state <> 'CLOSED' AND conclusion IS NULL)),
    CONSTRAINT remediation_event_authority_state_ck CHECK (authority_state IS NULL OR authority_state ~ '^[A-Z_]{1,32}$'),
    CONSTRAINT remediation_event_attempt_ck CHECK (
        (attempt IS NULL AND attempt_outcome IS NULL AND reported_at IS NULL)
        OR (attempt IS NOT NULL AND attempt >= 1
            AND (attempt_outcome IS NULL OR attempt_outcome ~ '^[A-Z_]{1,32}$')
            AND (attempt_outcome IS NULL) = (reported_at IS NULL))),
    -- Verification starts from an outcome and its time, or not at all.
    CONSTRAINT remediation_event_verifying_ck CHECK (state <> 'VERIFYING' OR reported_at IS NOT NULL),
    CONSTRAINT remediation_event_detail_ck CHECK (detail IS NULL OR detail ~ '^[a-z][a-z0-9_-]{0,63}$'),
    CONSTRAINT remediation_event_evidence_ck CHECK (evidence IS NULL OR (left(evidence, 1) = '{' AND octet_length(evidence) <= 16384)),
    CONSTRAINT remediation_event_verified_ck CHECK (
        (conclusion IS NOT NULL AND conclusion IN ('VERIFIED', 'NOT_SATISFIED', 'PARTIALLY_VERIFIED', 'UNKNOWN'))
        = (evidence IS NOT NULL))
);

-- The cluster's own answers, once for each remediation.
CREATE TABLE remediation_access_review (
    operation_id uuid        NOT NULL,
    answers      text        NOT NULL,
    asked_at     timestamptz NOT NULL,
    finished_at  timestamptz NOT NULL,
    received_at  timestamptz NOT NULL,
    delivered_by text        NOT NULL,
    CONSTRAINT remediation_access_review_pk PRIMARY KEY (operation_id),
    CONSTRAINT remediation_access_review_operation_fk FOREIGN KEY (operation_id) REFERENCES remediation (operation_id),
    CONSTRAINT remediation_access_review_answers_ck CHECK (left(answers, 1) = '[' AND octet_length(answers) <= 16384),
    CONSTRAINT remediation_access_review_times_ck CHECK (finished_at >= asked_at),
    CONSTRAINT remediation_access_review_delivered_by_ck CHECK (length(delivered_by) BETWEEN 1 AND 256)
);

-- --- Guards --------------------------------------------------------------------------------------

CREATE FUNCTION remediation_reject_modification() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION '% on % is not allowed: remediation records are never changed', TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$;

-- The only change to a remediation: closing it, once, with its CLOSED event.
CREATE FUNCTION remediation_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF OLD.closed_at IS NOT NULL OR NEW.closed_at IS NULL OR to_jsonb(NEW) - 'closed_at' <> to_jsonb(OLD) - 'closed_at' THEN
        RAISE EXCEPTION 'remediation % can only be closed, once', OLD.operation_id USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM identivyr.remediation_event e WHERE e.operation_id = NEW.operation_id
                   AND e.state = 'CLOSED' AND e.occurred_at = NEW.closed_at) THEN
        RAISE EXCEPTION 'remediation % has no conclusion', OLD.operation_id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

-- An event follows the last one, by an allowed step, and names the ledger event of this remediation.
CREATE FUNCTION remediation_event_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    last_number integer;
    last_state  text;
BEGIN
    SELECT e.number, e.state INTO last_number, last_state FROM identivyr.remediation_event e
        WHERE e.operation_id = NEW.operation_id ORDER BY e.number DESC LIMIT 1;
    IF NEW.number <> coalesce(last_number, 0) + 1 THEN
        RAISE EXCEPTION 'event % of remediation % is out of order', NEW.number, NEW.operation_id
            USING ERRCODE = 'unique_violation';
    END IF;
    IF NOT coalesce(CASE NEW.state
            WHEN 'PROPOSED' THEN last_state IS NULL
            WHEN 'SUBMITTED' THEN last_state IN ('PROPOSED', 'SUBMITTED')
            WHEN 'VERIFYING' THEN last_state = 'SUBMITTED'
            WHEN 'CLOSED' THEN CASE NEW.conclusion
                WHEN 'NOT_ACCEPTED' THEN last_state = 'PROPOSED'
                WHEN 'NOT_CHANGED' THEN last_state = 'SUBMITTED'
                ELSE last_state = 'VERIFYING' END
            END, false) THEN
        RAISE EXCEPTION 'remediation % cannot go from % to %', NEW.operation_id, last_state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM identivyr.ledger_event l WHERE l.event_id = NEW.ledger_event_id
                   AND l.target_type = 'remediation' AND l.target_id = NEW.operation_id::text) THEN
        RAISE EXCEPTION 'event % of remediation % is not in the ledger', NEW.number, NEW.operation_id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

-- Answers count only for a remediation that is being verified: before, they would be about the old state.
CREATE FUNCTION remediation_access_review_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF (SELECT e.state FROM identivyr.remediation_event e WHERE e.operation_id = NEW.operation_id
        ORDER BY e.number DESC LIMIT 1) IS DISTINCT FROM 'VERIFYING' THEN
        RAISE EXCEPTION 'remediation % is not being verified', NEW.operation_id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

-- At commit: a remediation has events, and is closed exactly if its last one says so.
CREATE FUNCTION remediation_complete() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF (SELECT r.closed_at IS NOT NULL FROM identivyr.remediation r WHERE r.operation_id = NEW.operation_id)
       IS DISTINCT FROM
       (SELECT e.state = 'CLOSED' FROM identivyr.remediation_event e WHERE e.operation_id = NEW.operation_id
        ORDER BY e.number DESC LIMIT 1) THEN
        RAISE EXCEPTION 'remediation % and its events disagree', NEW.operation_id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION remediation_reject_modification(), remediation_guard(), remediation_event_guard(),
    remediation_access_review_guard(), remediation_complete() FROM PUBLIC;

CREATE TRIGGER remediation_only_closed BEFORE UPDATE ON remediation FOR EACH ROW EXECUTE FUNCTION remediation_guard();
CREATE TRIGGER remediation_no_delete BEFORE DELETE OR TRUNCATE ON remediation
    FOR EACH STATEMENT EXECUTE FUNCTION remediation_reject_modification();
CREATE TRIGGER remediation_event_in_order BEFORE INSERT ON remediation_event
    FOR EACH ROW EXECUTE FUNCTION remediation_event_guard();
CREATE TRIGGER remediation_event_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON remediation_event
    FOR EACH STATEMENT EXECUTE FUNCTION remediation_reject_modification();
CREATE TRIGGER remediation_access_review_in_time BEFORE INSERT ON remediation_access_review
    FOR EACH ROW EXECUTE FUNCTION remediation_access_review_guard();
CREATE TRIGGER remediation_access_review_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON remediation_access_review
    FOR EACH STATEMENT EXECUTE FUNCTION remediation_reject_modification();
CREATE CONSTRAINT TRIGGER remediation_has_events AFTER INSERT ON remediation
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION remediation_complete();
CREATE CONSTRAINT TRIGGER remediation_event_agrees AFTER INSERT ON remediation_event
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION remediation_complete();

-- --- Privileges ----------------------------------------------------------------------------------

REVOKE ALL ON TABLE remediation, remediation_event, remediation_access_review FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE remediation, remediation_event, remediation_access_review TO identivyr_app;
GRANT UPDATE (closed_at) ON TABLE remediation TO identivyr_app;
