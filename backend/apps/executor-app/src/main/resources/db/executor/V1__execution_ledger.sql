-- The executor's ledger (ADR-053): which grants were used, and what is known of each attempt.
--
-- It is written before the target is touched. The rules of io.identivyr.remediation.ExecutionState are repeated
-- here on purpose: a defect of the executor, or a second executor, cannot record a step that they forbid.
-- Owner: executor_owner. The runtime role identivyr_executor may only read, insert, and change the state of an
-- attempt; it can delete nothing and rewrite no history.

CREATE TABLE operation (
    operation_id     uuid PRIMARY KEY,
    digest           text NOT NULL,
    -- The canonical document, needed to observe the target after a crash. It holds no credential.
    document         text NOT NULL CHECK (octet_length(document) BETWEEN 2 AND 8192),
    first_claimed_at timestamptz NOT NULL,
    CONSTRAINT operation_digest_ck CHECK (digest = encode(sha256(convert_to(document, 'UTF8')), 'hex'))
);

CREATE TABLE attempt (
    -- The grant's jti: a grant is used once, for one operation.
    grant_id     uuid PRIMARY KEY,
    operation_id uuid NOT NULL REFERENCES operation,
    ordinal      integer NOT NULL CHECK (ordinal BETWEEN 1 AND 10),
    state        text NOT NULL,
    changed_at   timestamptz NOT NULL,
    -- The last state whose outcome the Approval Authority acknowledged.
    acknowledged text,
    UNIQUE (operation_id, ordinal)
);

CREATE TABLE attempt_step (
    from_state text NOT NULL,
    to_state   text NOT NULL,
    PRIMARY KEY (from_state, to_state)
);
INSERT INTO attempt_step VALUES
    ('CLAIMED', 'APPLYING'), ('CLAIMED', 'FOUND_ABSENT'), ('CLAIMED', 'PRECONDITION_CHANGED'), ('CLAIMED', 'REFUSED'),
    ('CLAIMED', 'NOT_APPLIED'), ('CLAIMED', 'UNKNOWN'),
    ('APPLYING', 'APPLIED'), ('APPLYING', 'FOUND_ABSENT'), ('APPLYING', 'PRECONDITION_CHANGED'),
    ('APPLYING', 'NOT_APPLIED'), ('APPLYING', 'UNKNOWN'),
    ('UNKNOWN', 'FOUND_ABSENT'), ('UNKNOWN', 'PRECONDITION_CHANGED'), ('UNKNOWN', 'NOT_APPLIED'), ('UNKNOWN', 'ABANDONED'),
    ('NOT_APPLIED', 'ABANDONED');

CREATE TABLE attempt_history (
    entry      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    grant_id   uuid NOT NULL REFERENCES attempt,
    state      text NOT NULL,
    changed_at timestamptz NOT NULL
);

-- A new attempt: the first of its operation, or the next after one that is known to have changed nothing.
CREATE FUNCTION attempt_new() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = executor, pg_temp AS $$
DECLARE
    previous attempt%ROWTYPE;
BEGIN
    -- Two claims of one operation wait for each other here.
    PERFORM 1 FROM operation WHERE operation_id = NEW.operation_id FOR UPDATE;
    SELECT * INTO previous FROM attempt WHERE operation_id = NEW.operation_id ORDER BY ordinal DESC LIMIT 1;
    IF NEW.state <> 'CLAIMED' OR NEW.acknowledged IS NOT NULL
            OR NEW.ordinal <> coalesce(previous.ordinal, 0) + 1
            OR (previous.grant_id IS NOT NULL AND previous.state <> 'NOT_APPLIED') THEN
        RAISE EXCEPTION 'this attempt is not allowed' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER attempt_new BEFORE INSERT ON attempt FOR EACH ROW EXECUTE FUNCTION attempt_new();

CREATE FUNCTION attempt_change() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = executor, pg_temp AS $$
BEGIN
    IF (NEW.grant_id, NEW.operation_id, NEW.ordinal) IS DISTINCT FROM (OLD.grant_id, OLD.operation_id, OLD.ordinal) THEN
        RAISE EXCEPTION 'an attempt keeps its identity' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = OLD.state THEN
        IF NEW.changed_at <> OLD.changed_at OR NEW.acknowledged IS DISTINCT FROM NEW.state THEN
            RAISE EXCEPTION 'only the current state can be acknowledged' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.acknowledged IS DISTINCT FROM OLD.acknowledged
            OR NOT EXISTS (SELECT 1 FROM attempt_step WHERE from_state = OLD.state AND to_state = NEW.state)
            OR EXISTS (SELECT 1 FROM attempt WHERE operation_id = OLD.operation_id AND ordinal > OLD.ordinal) THEN
        RAISE EXCEPTION 'this step is not allowed' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER attempt_change BEFORE UPDATE ON attempt FOR EACH ROW EXECUTE FUNCTION attempt_change();

CREATE FUNCTION attempt_record() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = executor, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.state <> OLD.state THEN
        INSERT INTO attempt_history (grant_id, state, changed_at) VALUES (NEW.grant_id, NEW.state, NEW.changed_at);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER attempt_record AFTER INSERT OR UPDATE ON attempt FOR EACH ROW EXECUTE FUNCTION attempt_record();

REVOKE ALL ON FUNCTION attempt_new(), attempt_change(), attempt_record() FROM PUBLIC;

GRANT USAGE ON SCHEMA executor TO identivyr_executor;
GRANT SELECT, INSERT ON operation TO identivyr_executor;
GRANT SELECT, INSERT, UPDATE (state, changed_at, acknowledged) ON attempt TO identivyr_executor;
GRANT SELECT ON attempt_step, attempt_history, flyway_schema_history TO identivyr_executor;
