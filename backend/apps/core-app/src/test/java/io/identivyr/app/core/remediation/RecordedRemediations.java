package io.identivyr.app.core.remediation;

import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.persistence.JdbcLedger;
import io.identivyr.app.core.persistence.LedgerComparisons;
import io.identivyr.app.core.remediation.RemediationProperties.Source;
import io.identivyr.evidence.Actor;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.evidence.Outcome;
import io.identivyr.evidence.Provenance;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;

/** Remediations as the core records them, with an authority that says what the test wants: for tests of what reads the records. */
public final class RecordedRemediations {

    private final StandInAuthority authority = new StandInAuthority();
    private final DataSource dataSource;
    private final RemediationService service;

    public RecordedRemediations(DataSource dataSource, CurrentStateProjection projection, String source, Clock clock) {
        this.dataSource = dataSource;
        JdbcLedger ledger = new JdbcLedger(dataSource);
        this.service = new RemediationService(new RemediationProperties(false, null, null,
                List.of(new Source(source, "spiffe://identivyr.lab/executor/kubernetes", false)), null, null, null, null, null),
                new JdbcRemediationStore(dataSource, ledger), ledger, new LedgerComparisons(dataSource, clock), new ClusterObservation(projection), authority,
                new ResidualAccess(new SourceLoader(projection, new SourceLoader.Bounds(1, 1000, 100, 100, Duration.ofSeconds(30)))), clock);
    }

    /** From a finding that governance stored. The authority has it afterwards. */
    public UUID propose(String finding) {
        UUID id = proposeOnly(finding);
        service.advance();
        return id;
    }

    public UUID proposeOnly(String finding) {
        return service.propose(new GovernanceFindings(dataSource), finding, "person-1", Instant.MAX, (target, payload, at) ->
                LedgerEventDraft.audit("admin.remediation.propose").occurredAt(at).actor(Actor.human("person-1")).correlationId("it")
                        .provenance(new Provenance("identivyr-core", "admin-api")).target(target).outcome(Outcome.SUCCESS).payload(payload).build()).id();
    }

    /** The authority refuses the next proposal. */
    public UUID refused(String finding) {
        authority.refuse = "not_covered";
        try {
            return propose(finding);
        } finally {
            authority.refuse = null;
        }
    }

    /** The authority says that it ended without an attempt. */
    public void ends(UUID operation, String state) {
        authority.operations.get(operation).state = state;
        service.advance();
    }

    public void attempted(UUID operation, String outcome, Instant at) {
        authority.operations.get(operation).attempt(outcome, at);
        service.advance();
    }

    public void concluded(UUID operation, String outcome, Instant at) {
        authority.operations.get(operation).conclude(outcome, at);
        service.advance();
    }

    public void advance() {
        service.advance();
    }
}
