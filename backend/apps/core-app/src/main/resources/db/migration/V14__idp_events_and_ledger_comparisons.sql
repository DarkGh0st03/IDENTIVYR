-- Collections of the identity provider's events, and comparisons of the ledger with the positions that the Approval
-- Authority keeps of it (ADR-062). What was found is in the ledger; here is only what the next one starts from.
--
-- Both tables are append-only, for every role including the owner, as the ledger is (V1). Each row is written with the
-- ledger event that says the same: a collection or a comparison that is not in the ledger did not happen.

CREATE TABLE idp_collection (
    collection_sequence bigint      NOT NULL,
    collected_at        timestamptz NOT NULL,
    -- The last event read of each kind, with the identity provider's own identifier and time. Null before the first.
    admin_event_id      text,
    admin_event_at      timestamptz,
    user_event_id       text,
    user_event_at       timestamptz,
    ledger_event_id     uuid        NOT NULL,
    CONSTRAINT idp_collection_pk PRIMARY KEY (collection_sequence),
    CONSTRAINT idp_collection_ledger_event_uk UNIQUE (ledger_event_id),
    CONSTRAINT idp_collection_admin_ck CHECK ((admin_event_id IS NULL) = (admin_event_at IS NULL) AND length(admin_event_id) BETWEEN 1 AND 64),
    CONSTRAINT idp_collection_user_ck CHECK ((user_event_id IS NULL) = (user_event_at IS NULL) AND length(user_event_id) BETWEEN 1 AND 64)
);

CREATE TABLE ledger_comparison (
    comparison_sequence bigint      NOT NULL,
    compared_at         timestamptz NOT NULL,
    outcome             text        NOT NULL,
    -- How many positions the authority keeps, and the last.
    positions           bigint      NOT NULL,
    last_position       bigint,
    last_hash           bytea,
    -- Whether the list had lost positions: then the next comparison does not start from it.
    list_cut            boolean     NOT NULL,
    ledger_event_id     uuid        NOT NULL,
    CONSTRAINT ledger_comparison_pk PRIMARY KEY (comparison_sequence),
    CONSTRAINT ledger_comparison_ledger_event_uk UNIQUE (ledger_event_id),
    CONSTRAINT ledger_comparison_outcome_ck CHECK (outcome IN ('EQUAL', 'DIFFERENT', 'NOTHING_TO_COMPARE')),
    CONSTRAINT ledger_comparison_positions_ck CHECK (positions >= 0 AND (positions = 0) = (last_position IS NULL)
        AND (last_position IS NULL) = (last_hash IS NULL) AND last_position >= positions AND octet_length(last_hash) = 32),
    CONSTRAINT ledger_comparison_cut_ck CHECK (outcome = 'DIFFERENT' OR NOT list_cut),
    CONSTRAINT ledger_comparison_nothing_ck CHECK ((outcome = 'EQUAL' AND positions > 0) OR (outcome = 'NOTHING_TO_COMPARE' AND positions = 0)
        OR outcome = 'DIFFERENT')
);

COMMENT ON TABLE idp_collection IS 'Append-only collections of the identity provider''s events: where the next one starts (ADR-062).';
COMMENT ON TABLE ledger_comparison IS 'Append-only comparisons of the ledger with the positions that the authority keeps (ADR-062).';

CREATE FUNCTION idp_collection_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.collection_sequence IS DISTINCT FROM (SELECT coalesce(max(c.collection_sequence), 0) + 1 FROM identivyr.idp_collection c) THEN
        RAISE EXCEPTION 'collection % does not follow the last one', NEW.collection_sequence USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM identivyr.ledger_event l WHERE l.event_id = NEW.ledger_event_id AND l.event_type = 'idp.events_collected') THEN
        RAISE EXCEPTION 'collection % is recorded without its ledger event', NEW.collection_sequence USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION ledger_comparison_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.comparison_sequence IS DISTINCT FROM (SELECT coalesce(max(c.comparison_sequence), 0) + 1 FROM identivyr.ledger_comparison c) THEN
        RAISE EXCEPTION 'comparison % does not follow the last one', NEW.comparison_sequence USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM identivyr.ledger_event l WHERE l.event_id = NEW.ledger_event_id AND l.event_type = 'ledger.compared') THEN
        RAISE EXCEPTION 'comparison % is recorded without its ledger event', NEW.comparison_sequence USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION administration_reject_modification() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION '%.% is append-only: % is not allowed', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER idp_collection_append BEFORE INSERT ON idp_collection
    FOR EACH ROW EXECUTE FUNCTION idp_collection_guard();
CREATE TRIGGER ledger_comparison_append BEFORE INSERT ON ledger_comparison
    FOR EACH ROW EXECUTE FUNCTION ledger_comparison_guard();
CREATE TRIGGER idp_collection_no_update_or_delete BEFORE UPDATE OR DELETE ON idp_collection
    FOR EACH ROW EXECUTE FUNCTION administration_reject_modification();
CREATE TRIGGER idp_collection_no_truncate BEFORE TRUNCATE ON idp_collection
    FOR EACH STATEMENT EXECUTE FUNCTION administration_reject_modification();
CREATE TRIGGER ledger_comparison_no_update_or_delete BEFORE UPDATE OR DELETE ON ledger_comparison
    FOR EACH ROW EXECUTE FUNCTION administration_reject_modification();
CREATE TRIGGER ledger_comparison_no_truncate BEFORE TRUNCATE ON ledger_comparison
    FOR EACH STATEMENT EXECUTE FUNCTION administration_reject_modification();

REVOKE ALL ON TABLE idp_collection, ledger_comparison FROM PUBLIC;
REVOKE ALL ON FUNCTION idp_collection_guard(), ledger_comparison_guard(), administration_reject_modification() FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE idp_collection, ledger_comparison TO identivyr_app;
