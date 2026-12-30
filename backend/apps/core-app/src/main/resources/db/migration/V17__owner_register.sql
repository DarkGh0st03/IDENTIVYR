-- Who is declared to answer for each non-human identity, as the last evaluation saw it (UIR-003). Decision: ADR-066.
--
-- Unlike the history of V9 these two tables are not append-only: an evaluation replaces what they hold. They name people by
-- their HR identifier, so only the last register is kept: whoever leaves the declarations leaves the tables with the next
-- evaluation. They prove nothing, are not in the ledger, and nothing is concluded from them.
--
-- The database checks what a reader relies on, whatever the application does:
--   1. a register is written only by the transaction that records its evaluation, and so are its entries, each on one of
--      the places that the register announces;
--   2. at commit there is one register and no other, with the entries it announces: it cannot be taken away alone, and a
--      transaction that fails leaves the one of before.
-- An evaluation recorded by an earlier build leaves the register of before too, which names its own evaluation.

CREATE TABLE governance_owner_register (
    evaluation_sequence bigint  NOT NULL,
    entry_count         integer NOT NULL,
    -- {"sources", "sources_not_declared", "counts"}: as owners-report writes them; {"without_identity": [{"source", "reason", "count"}]}
    document            text    NOT NULL,
    CONSTRAINT governance_owner_register_pk PRIMARY KEY (evaluation_sequence),
    CONSTRAINT governance_owner_register_evaluation_fk FOREIGN KEY (evaluation_sequence)
        REFERENCES governance_evaluation (evaluation_sequence),
    CONSTRAINT governance_owner_register_count_ck CHECK (entry_count >= 0),
    CONSTRAINT governance_owner_register_document_ck CHECK (document IS JSON OBJECT)
);

CREATE TABLE governance_owner_entry (
    evaluation_sequence bigint  NOT NULL,
    -- Its place in the register, from 1 to entry_count.
    ordinal             integer NOT NULL,
    source              text    NOT NULL,
    type                text    NOT NULL,
    outcome             text    NOT NULL,
    -- Whether the declarations name an owner, or the person whose login role it is. Who, is in the document alone.
    declared            boolean NOT NULL,
    -- The name in lower case, as the application writes it: what is searched.
    search_name         text    NOT NULL,
    -- The entry as owners-report writes it.
    document            text    NOT NULL,
    CONSTRAINT governance_owner_entry_pk PRIMARY KEY (evaluation_sequence, ordinal),
    -- The entries go with their register: the application may delete only that.
    CONSTRAINT governance_owner_entry_register_fk FOREIGN KEY (evaluation_sequence)
        REFERENCES governance_owner_register (evaluation_sequence) ON DELETE CASCADE,
    CONSTRAINT governance_owner_entry_outcome_ck CHECK (outcome IN ('violation', 'compliant', 'absent', 'not-applicable', 'not-evaluable', 'not-judged')),
    CONSTRAINT governance_owner_entry_document_ck CHECK (document IS JSON OBJECT)
);

COMMENT ON TABLE governance_owner_register IS 'The register of declared owners of the last evaluation that saved one. Replaced, never kept (ADR-066).';
COMMENT ON TABLE governance_owner_entry IS 'The non-human identities of governance_owner_register, with their declared owner.';

-- xmin names the transaction that wrote the row, as in V9.
CREATE FUNCTION governance_owner_register_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM identivyr.governance_evaluation e
                    WHERE e.evaluation_sequence = NEW.evaluation_sequence AND e.xmin = pg_current_xact_id()::xid) THEN
        RAISE EXCEPTION 'evaluation % is not being recorded by this transaction', NEW.evaluation_sequence
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION governance_owner_entry_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM identivyr.governance_owner_register r
                    WHERE r.evaluation_sequence = NEW.evaluation_sequence AND r.xmin = pg_current_xact_id()::xid
                      AND NEW.ordinal BETWEEN 1 AND r.entry_count) THEN
        RAISE EXCEPTION 'the register of evaluation % is not being written by this transaction, or has no place %',
            NEW.evaluation_sequence, NEW.ordinal USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION governance_owner_register_complete() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    registers bigint;
    announced bigint;
    entries   bigint;
BEGIN
    SELECT count(*), sum(r.entry_count) INTO registers, announced FROM identivyr.governance_owner_register r;
    SELECT count(*) INTO entries FROM identivyr.governance_owner_entry;
    IF registers <> 1 OR entries <> announced THEN
        RAISE EXCEPTION 'there must be one register of owners, with the entries it announces'
            USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NULL;
END
$$;

CREATE FUNCTION governance_owner_reject_modification() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'the register of owners is replaced, never changed: % on %.% is not allowed', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER governance_owner_register_write BEFORE INSERT ON governance_owner_register
    FOR EACH ROW EXECUTE FUNCTION governance_owner_register_guard();
CREATE TRIGGER governance_owner_entry_write BEFORE INSERT ON governance_owner_entry
    FOR EACH ROW EXECUTE FUNCTION governance_owner_entry_guard();
CREATE CONSTRAINT TRIGGER governance_owner_register_complete AFTER INSERT OR DELETE ON governance_owner_register
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION governance_owner_register_complete();
CREATE TRIGGER governance_owner_register_no_update BEFORE UPDATE ON governance_owner_register
    FOR EACH ROW EXECUTE FUNCTION governance_owner_reject_modification();
CREATE TRIGGER governance_owner_register_no_truncate BEFORE TRUNCATE ON governance_owner_register
    FOR EACH STATEMENT EXECUTE FUNCTION governance_owner_reject_modification();
CREATE TRIGGER governance_owner_entry_no_update BEFORE UPDATE ON governance_owner_entry
    FOR EACH ROW EXECUTE FUNCTION governance_owner_reject_modification();
CREATE TRIGGER governance_owner_entry_no_truncate BEFORE TRUNCATE ON governance_owner_entry
    FOR EACH STATEMENT EXECUTE FUNCTION governance_owner_reject_modification();

REVOKE ALL ON TABLE governance_owner_register, governance_owner_entry FROM PUBLIC;
REVOKE ALL ON FUNCTION governance_owner_register_guard(), governance_owner_entry_guard(), governance_owner_register_complete(),
    governance_owner_reject_modification() FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON TABLE governance_owner_register TO identivyr_app;
GRANT SELECT, INSERT ON TABLE governance_owner_entry TO identivyr_app;
