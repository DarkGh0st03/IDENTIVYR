-- One more governance rule (ADR-051 point 24): G10, a credential or account that is expired but still enabled, or that does
-- not meet a declared credential policy (maximum age, mandatory expiry, warning window).
--
-- Applied by identivyr_migrator acting as identivyr_owner, like the earlier versions, which are unchanged. It widens the
-- two checks of V15 and changes nothing else: every row that they accepted is still accepted. One statement, so that no
-- moment exists without them. It runs after V15 (G09), so the list is G01-G10 and the pattern 'G(0[1-9]|10)'.

ALTER TABLE governance_finding_event
    DROP CONSTRAINT governance_finding_event_rule_ck,
    DROP CONSTRAINT governance_finding_event_key_ck,
    ADD CONSTRAINT governance_finding_event_rule_ck CHECK (rule IN ('G01', 'G02', 'G03', 'G04', 'G05', 'G06', 'G07', 'G08', 'G09', 'G10')),
    ADD CONSTRAINT governance_finding_event_key_ck CHECK (finding_key ~ '^G(0[1-9]|10):[0-9a-f]{64}$' AND left(finding_key, 3) = rule);
