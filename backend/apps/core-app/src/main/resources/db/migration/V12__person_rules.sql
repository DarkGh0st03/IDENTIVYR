-- Two more governance rules (ADR-051 points 17 and 18): G06, an account that leads to no person, and G07, a person in two
-- incompatible groups.
--
-- Applied by identivyr_migrator acting as identivyr_owner, like the earlier versions, which are unchanged. It widens two
-- checks of V9 and changes nothing else: every row that they accepted is still accepted. One statement, so that no moment
-- exists without them.

ALTER TABLE governance_finding_event
    DROP CONSTRAINT governance_finding_event_rule_ck,
    DROP CONSTRAINT governance_finding_event_key_ck,
    ADD CONSTRAINT governance_finding_event_rule_ck CHECK (rule IN ('G01', 'G02', 'G03', 'G04', 'G05', 'G06', 'G07')),
    ADD CONSTRAINT governance_finding_event_key_ck CHECK (finding_key ~ '^G0[1-7]:[0-9a-f]{64}$' AND left(finding_key, 3) = rule);
