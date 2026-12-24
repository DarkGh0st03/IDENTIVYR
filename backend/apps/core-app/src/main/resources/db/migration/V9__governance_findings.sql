-- Governance evaluations and the history of their findings (M3-B). Decision: ADR-051.
--
-- Both tables are append-only, for every role including the owner, as the ledger is (V1). An evaluation has one event
-- for every finding that was open before it or is open after it, so it can be read alone; the current state of a finding
-- is its last event and is never stored (view governance_finding).
--
-- The database checks what a reader relies on, whatever the application does:
--   1. evaluations are numbered without gaps and never go back in time;
--   2. an event is written only by the transaction that writes its evaluation, on one of the places the evaluation
--      announces: once the check of point 3 has passed all are taken, so nothing can follow it, whenever it runs;
--   3. at commit, the evaluation has the events it announces, its ledger event exists, a finding that was open is
--      never passed over, and only one that was open is changed or closed.
-- It cannot check that a change is true: content_digest, also in the ledger event, shows a later alteration.

CREATE TABLE governance_evaluation (
    evaluation_sequence             bigint      NOT NULL,
    evaluation_id                   uuid        NOT NULL,
    evaluated_at                    timestamptz NOT NULL,
    recorded_at                     timestamptz NOT NULL DEFAULT now(),
    rules_version                   text        NOT NULL,
    declarations_id                 text        NOT NULL,
    declarations_version            integer     NOT NULL,
    declarations_digest             text        NOT NULL,
    projection_configuration_digest text        NOT NULL,
    identity_configuration_digest   text        NOT NULL,
    -- {"epochs": {source: epoch}, "assessments": [{"rule", "source", "outcome", "count"}],
    --  "notEvaluable": [{"rule", "object", "related", "reasons"}], "runsInProgress": [{"source", "runId", "status"}]}
    document                        text        NOT NULL,
    event_count                     integer     NOT NULL,
    open_count                      integer     NOT NULL,
    content_digest                  text        NOT NULL,
    ledger_event_id                 uuid        NOT NULL,
    CONSTRAINT governance_evaluation_pk PRIMARY KEY (evaluation_sequence),
    CONSTRAINT governance_evaluation_id_uk UNIQUE (evaluation_id),
    CONSTRAINT governance_evaluation_ledger_event_uk UNIQUE (ledger_event_id),
    CONSTRAINT governance_evaluation_sequence_ck CHECK (evaluation_sequence >= 1),
    CONSTRAINT governance_evaluation_version_ck CHECK (declarations_version >= 1),
    CONSTRAINT governance_evaluation_counts_ck CHECK (open_count BETWEEN 0 AND event_count),
    CONSTRAINT governance_evaluation_digests_ck CHECK (declarations_digest ~ '^[0-9a-f]{64}$' AND content_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT governance_evaluation_document_ck CHECK (document IS JSON OBJECT)
);

CREATE TABLE governance_finding_event (
    evaluation_sequence bigint  NOT NULL,
    -- Its place among the events of the evaluation, from 1 to event_count.
    ordinal             integer NOT NULL,
    finding_key         text    NOT NULL,
    change              text    NOT NULL,
    -- The evaluation that opened the finding this time: a finding that comes back has the same key and another opening.
    opened_sequence     bigint  NOT NULL,
    rule                text    NOT NULL,
    severity            text    NOT NULL,
    object_source       text    NOT NULL,
    object_type         text    NOT NULL,
    object_id           text    NOT NULL,
    -- The divergence last seen. Unchanged by an evaluation that could not tell.
    condition           text    NOT NULL,
    document            text    NOT NULL,
    CONSTRAINT governance_finding_event_pk PRIMARY KEY (evaluation_sequence, finding_key),
    CONSTRAINT governance_finding_event_ordinal_uk UNIQUE (evaluation_sequence, ordinal),
    CONSTRAINT governance_finding_event_evaluation_fk FOREIGN KEY (evaluation_sequence)
        REFERENCES governance_evaluation (evaluation_sequence),
    CONSTRAINT governance_finding_event_opened_ck CHECK (
        CASE WHEN change = 'OPENED' THEN opened_sequence = evaluation_sequence ELSE opened_sequence < evaluation_sequence END),
    CONSTRAINT governance_finding_event_change_ck CHECK (change IN
        ('OPENED', 'UNCHANGED', 'CHANGED', 'NOT_VERIFIABLE', 'CLOSED_COMPLIANT', 'CLOSED_ABSENT')),
    CONSTRAINT governance_finding_event_rule_ck CHECK (rule IN ('G01', 'G02', 'G03', 'G04', 'G05')),
    CONSTRAINT governance_finding_event_severity_ck CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH')),
    CONSTRAINT governance_finding_event_key_ck CHECK (finding_key ~ '^G0[1-5]:[0-9a-f]{64}$' AND left(finding_key, 3) = rule),
    CONSTRAINT governance_finding_event_condition_ck CHECK (condition ~ '^[0-9a-f]{64}$'),
    CONSTRAINT governance_finding_event_document_ck CHECK (document IS JSON OBJECT)
);

CREATE INDEX governance_finding_event_history_ix ON governance_finding_event (finding_key, evaluation_sequence DESC);

COMMENT ON TABLE governance_evaluation IS 'Append-only governance evaluations (M3-B, ADR-051).';
COMMENT ON TABLE governance_finding_event IS
    'Append-only history of governance findings: one event per evaluation for each finding open before or after it.';

CREATE VIEW governance_finding AS
SELECT DISTINCT ON (e.finding_key) e.*, e.change NOT IN ('CLOSED_COMPLIANT', 'CLOSED_ABSENT') AS open
  FROM governance_finding_event e
 ORDER BY e.finding_key, e.evaluation_sequence DESC;

COMMENT ON VIEW governance_finding IS 'The current state of every finding ever opened: its last event.';

CREATE FUNCTION governance_evaluation_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    last_sequence bigint;
    last_time     timestamptz;
BEGIN
    SELECT e.evaluation_sequence, e.evaluated_at INTO last_sequence, last_time
      FROM identivyr.governance_evaluation e ORDER BY e.evaluation_sequence DESC LIMIT 1;
    IF NEW.evaluation_sequence IS DISTINCT FROM coalesce(last_sequence, 0) + 1 THEN
        RAISE EXCEPTION 'evaluation % does not follow the last one', NEW.evaluation_sequence
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.evaluated_at < last_time THEN
        RAISE EXCEPTION 'evaluation % is older than the last one', NEW.evaluation_sequence
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

-- xmin names the transaction that wrote the row: only that one may still add events to it, on a place that is announced.
-- The transaction can make the deferred check below run early (SET CONSTRAINTS): the places are what stops it afterwards.
CREATE FUNCTION governance_finding_event_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM identivyr.governance_evaluation e
                    WHERE e.evaluation_sequence = NEW.evaluation_sequence AND e.xmin = pg_current_xact_id()::xid
                      AND NEW.ordinal BETWEEN 1 AND e.event_count) THEN
        RAISE EXCEPTION 'evaluation % is not being recorded by this transaction, or has no place %', NEW.evaluation_sequence, NEW.ordinal
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION governance_evaluation_complete() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    closed CONSTANT text[] := ARRAY['CLOSED_COMPLIANT', 'CLOSED_ABSENT'];
    events bigint;
    opened bigint;
    wrong  bigint;
BEGIN
    SELECT count(*), count(*) FILTER (WHERE NOT n.change = ANY (closed)) INTO events, opened
      FROM identivyr.governance_finding_event n WHERE n.evaluation_sequence = NEW.evaluation_sequence;
    IF events <> NEW.event_count OR opened <> NEW.open_count THEN
        RAISE EXCEPTION 'evaluation % does not have the events it announces', NEW.evaluation_sequence
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    -- Every finding open before is named again, with its opening; nothing else continues, changes or closes.
    SELECT count(*) INTO wrong
      FROM (SELECT b.finding_key, b.opened_sequence FROM identivyr.governance_finding_event b
             WHERE b.evaluation_sequence = NEW.evaluation_sequence - 1 AND NOT b.change = ANY (closed)) AS before
      FULL JOIN (SELECT n.finding_key, n.opened_sequence, n.change FROM identivyr.governance_finding_event n
                  WHERE n.evaluation_sequence = NEW.evaluation_sequence) AS now USING (finding_key)
     WHERE now.finding_key IS NULL
        OR (before.finding_key IS NULL) <> (now.change = 'OPENED')
        OR before.opened_sequence <> now.opened_sequence;
    IF wrong > 0 THEN
        RAISE EXCEPTION 'evaluation % does not continue the last one for % finding(s)', NEW.evaluation_sequence, wrong
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    -- Not a foreign key: the ledger depends on nothing, and its own rules are the ones that answer (as in V6).
    IF NOT EXISTS (SELECT 1 FROM identivyr.ledger_event l
                    WHERE l.event_id = NEW.ledger_event_id AND l.event_type = 'governance.evaluation_recorded'
                      AND l.target_type = 'governance_evaluation' AND l.target_id = NEW.evaluation_id::text) THEN
        RAISE EXCEPTION 'evaluation % is recorded without its ledger event', NEW.evaluation_sequence
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION governance_reject_modification() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'the governance history is append-only: % on %.% is not allowed', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER governance_evaluation_append BEFORE INSERT ON governance_evaluation
    FOR EACH ROW EXECUTE FUNCTION governance_evaluation_guard();
CREATE TRIGGER governance_finding_event_append BEFORE INSERT ON governance_finding_event
    FOR EACH ROW EXECUTE FUNCTION governance_finding_event_guard();
CREATE CONSTRAINT TRIGGER governance_evaluation_complete AFTER INSERT ON governance_evaluation
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION governance_evaluation_complete();
CREATE TRIGGER governance_evaluation_no_update_or_delete BEFORE UPDATE OR DELETE ON governance_evaluation
    FOR EACH ROW EXECUTE FUNCTION governance_reject_modification();
CREATE TRIGGER governance_evaluation_no_truncate BEFORE TRUNCATE ON governance_evaluation
    FOR EACH STATEMENT EXECUTE FUNCTION governance_reject_modification();
CREATE TRIGGER governance_finding_event_no_update_or_delete BEFORE UPDATE OR DELETE ON governance_finding_event
    FOR EACH ROW EXECUTE FUNCTION governance_reject_modification();
CREATE TRIGGER governance_finding_event_no_truncate BEFORE TRUNCATE ON governance_finding_event
    FOR EACH STATEMENT EXECUTE FUNCTION governance_reject_modification();

REVOKE ALL ON TABLE governance_evaluation, governance_finding_event, governance_finding FROM PUBLIC;
REVOKE ALL ON FUNCTION governance_evaluation_guard(), governance_finding_event_guard(), governance_evaluation_complete(),
    governance_reject_modification() FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE governance_evaluation, governance_finding_event TO identivyr_app;
GRANT SELECT ON TABLE governance_finding TO identivyr_app;
