-- Relationship applicability (M1.2 review, R03). Decisions: ADR-039 §5.
--
-- Applied by identivyr_migrator acting as identivyr_owner, like V1 to V3, which are unchanged.
--
-- A read-only view; no table, column or stored observation changes. source_relationship keeps every
-- positive observation (history is never removed, and absence is never inferred from incomplete
-- information). This view says, for each published relationship, what that history allows a reader
-- to claim about the relationship NOW, from the latest published run that covered its entry
-- (same source, partition and relationship type, any coverage status):
--
--   OBSERVED_IN_LATEST_COVERING_RUN  the latest covering run observed it, and both endpoints are
--                                    currently observed. The only value a consumer may treat as
--                                    currently applicable.
--   APPLICABILITY_UNKNOWN            observed earlier, but the latest covering run did not observe it
--                                    and could not prove it absent (a fuzzy join, a failed or partial
--                                    entry), or no covering run is known (rows before V3).
--   ENDPOINT_NOT_OBSERVED            one endpoint is not currently observed (for example a Role or
--                                    ServiceAccount deleted and recreated under the same name: a new
--                                    UID, so the old link points at an object no longer observed).
--   NOT_OBSERVED_IN_COMPLETE_RUN     a negative observation of the link itself.
--
-- newly_resolved: first observed by the latest covering run.
--
-- This is not a current-state projection or an effective-permission evaluation: those belong to M1.4
-- and M2 (backlog: mandatory condition before either consumes relationships).

CREATE VIEW source_relationship_applicability WITH (security_invoker = true) AS
SELECT sr.relationship_id,
       sr.source_system,
       sr.relationship_type,
       sr.from_type,
       sr.from_native_id,
       sr.to_type,
       sr.to_native_id,
       sr.partition,
       sr.presence,
       sr.first_run_id,
       sr.last_run_id,
       latest.run_id AS latest_covering_run_id,
       (latest.run_id IS NOT NULL AND sr.first_run_id = latest.run_id AND sr.presence = 'OBSERVED') AS newly_resolved,
       CASE
           WHEN sr.presence <> 'OBSERVED' THEN 'NOT_OBSERVED_IN_COMPLETE_RUN'
           WHEN from_object.presence IS DISTINCT FROM 'OBSERVED'
                OR to_object.presence IS DISTINCT FROM 'OBSERVED' THEN 'ENDPOINT_NOT_OBSERVED'
           WHEN sr.partition IS NULL OR latest.run_id IS NULL THEN 'APPLICABILITY_UNKNOWN'
           WHEN sr.last_run_id = latest.run_id THEN 'OBSERVED_IN_LATEST_COVERING_RUN'
           ELSE 'APPLICABILITY_UNKNOWN'
       END AS applicability
FROM source_relationship sr
LEFT JOIN source_object from_object
       ON from_object.source_system = sr.source_system
      AND from_object.object_type = sr.from_type
      AND from_object.native_id = sr.from_native_id
LEFT JOIN source_object to_object
       ON to_object.source_system = sr.source_system
      AND to_object.object_type = sr.to_type
      AND to_object.native_id = sr.to_native_id
LEFT JOIN LATERAL (
    SELECT r.run_id
    FROM observation_run r
    JOIN observation_coverage c ON c.run_id = r.run_id
    WHERE r.source_system = sr.source_system
      AND r.status = 'PUBLISHED'
      AND c.kind = 'relationship'
      AND c.partition = sr.partition
      AND c.observed_type = sr.relationship_type
    ORDER BY r.closed_at DESC, r.run_id
    LIMIT 1
) latest ON true;

COMMENT ON VIEW source_relationship_applicability IS
    'Current applicability of published relationships (M1.2 R03). Only OBSERVED_IN_LATEST_COVERING_RUN is current evidence.';

-- --- Privileges ----------------------------------------------------------------------------------

REVOKE ALL ON TABLE source_relationship_applicability FROM PUBLIC;
GRANT SELECT ON TABLE source_relationship_applicability TO identivyr_app;
