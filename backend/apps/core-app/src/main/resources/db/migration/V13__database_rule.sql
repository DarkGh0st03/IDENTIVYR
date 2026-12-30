-- One more governance rule (ADR-051 point 19): G08, a role membership or a privilege of a PostgreSQL server that nobody approved,
-- or that was approved and is not there.
--
-- Applied by identivyr_migrator acting as identivyr_owner, like the earlier versions, which are unchanged. It widens two
-- checks of V12 and changes nothing else: every row that they accepted is still accepted. One statement, so that no moment
-- exists without them.

ALTER TABLE governance_finding_event
    DROP CONSTRAINT governance_finding_event_rule_ck,
    DROP CONSTRAINT governance_finding_event_key_ck,
    ADD CONSTRAINT governance_finding_event_rule_ck CHECK (rule IN ('G01', 'G02', 'G03', 'G04', 'G05', 'G06', 'G07', 'G08')),
    ADD CONSTRAINT governance_finding_event_key_ck CHECK (finding_key ~ '^G0[1-8]:[0-9a-f]{64}$' AND left(finding_key, 3) = rule);
