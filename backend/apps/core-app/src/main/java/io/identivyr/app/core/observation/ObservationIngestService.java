package io.identivyr.app.core.observation;

import io.identivyr.app.core.observation.JdbcObservationStore.Completed;
import io.identivyr.app.core.observation.JdbcObservationStore.Stored;
import io.identivyr.observation.CanonicalJson;
import io.identivyr.observation.ObservationBatch;
import io.identivyr.observation.ObservationWireFormat;
import io.identivyr.observation.RunCompletion;
import io.identivyr.observation.RunStart;
import java.time.Clock;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Accepts runs from authenticated read planes (M1.1; authorization per connector instance since M1.2).
 *
 * <p>Authorization is exact and deny-by-default ({@link ConnectorAuthorization}): the peer's service
 * identity must be the configured client of the run's connector instance, and the run must stay within
 * the core's policy for that instance (source, connector type, mode, boundary, capabilities,
 * consistency, source identity). It is checked when the run opens and again, against the stored run,
 * on every batch and on completion, before any duplicate test. Later deliveries of a run are accepted
 * only from the peer that started it. Content is identified by the SHA-256 of its canonical JSON, so a
 * repeated delivery is recognised whatever its formatting. Logs carry run ids and counts only.
 *
 * <p>A completion with something to publish is only received here; {@link ObservationPublisher} publishes it
 * and is told through {@code received} (ADR-047).
 *
 * <p>A completion refused for its source identity alone closes the run {@code REJECTED} (committed) and
 * is then answered {@code 403} with the same code as before V6; a repeated identical completion gets the
 * same answer, and the run does not change.
 */
public final class ObservationIngestService {

    private static final Logger LOG = LoggerFactory.getLogger(ObservationIngestService.class);

    private final JdbcObservationStore store;
    private final ObservationIngestProperties properties;
    private final ConnectorAuthorization authorization;
    private final Clock clock;
    private final Runnable received;

    public ObservationIngestService(JdbcObservationStore store, ObservationIngestProperties properties,
            ConnectorAuthorization authorization, Clock clock, Runnable received) {
        this.store = store;
        this.properties = properties;
        this.authorization = authorization;
        this.clock = clock;
        this.received = received;
    }

    public Stored start(String peer, String pathRun, RunStart start) {
        if (!start.run().toString().equals(pathRun)) {
            throw IngestRejection.badRequest("path-mismatch");
        }
        authorization.authorizeStart(peer, start);
        Optional<String> pinned = authorization.policy(peer, start.instance()).flatMap(ConnectorAuthorization.Policy::sourceIdentity);
        Stored stored = store.start(start, peer, Digests.sha256(CanonicalJson.write(ObservationWireFormat.encode(start))),
                clock.instant(), properties.abandonOpenRunsAfter(), pinned);
        LOG.info("Observation run {} {}: {} via {} ({} {}), mode {}, {} partition(s), {} coverage entries", start.run(),
                stored == Stored.CREATED ? "opened" : "re-announced", start.source(), start.instance(), start.connectorType(),
                start.connectorVersion(), start.mode(), start.boundary().partitions().size(), start.boundary().entries().size());
        return stored;
    }

    public Stored batch(String peer, String pathRun, int pathSequence, ObservationBatch batch) {
        if (!batch.run().toString().equals(pathRun) || batch.sequence() != pathSequence) {
            throw IngestRejection.badRequest("path-mismatch");
        }
        Stored stored = store.batch(batch, peer, Digests.sha256(CanonicalJson.write(ObservationWireFormat.encode(batch))),
                clock.instant(), run -> authorization.revalidate(peer, run));
        LOG.debug("Observation run {} batch {} {} ({} observations)", batch.run(), batch.sequence(), stored, batch.size());
        return stored;
    }

    /**
     * Receives a completion. {@code COMPLETING} means that it is stored and will be published or rejected
     * later; the same completion, sent again, asks for the outcome (ADR-047).
     */
    public Completed complete(String peer, String pathRun, RunCompletion completion) {
        if (!completion.run().toString().equals(pathRun)) {
            throw IngestRejection.badRequest("path-mismatch");
        }
        String document = CanonicalJson.write(ObservationWireFormat.encode(completion));
        Completed completed = store.complete(completion, peer, Digests.sha256(document), document, clock.instant(),
                run -> authorization.authorizeCompletionClaims(peer, run, completion));
        if (completed.rejection().isPresent()) {
            // The run is already closed REJECTED, and committed: the refusal is answered only now, so that
            // the error response can never roll the record back (M1.4a).
            String code = completed.rejection().get();
            throw code.equals("publication-failed") ? IngestRejection.conflict(code) : IngestRejection.forbidden(code);
        }
        if (!completed.duplicate()) {
            LOG.info("Observation run {} {} (outcome {}, consistency {}): {} batch(es), {} object(s), {} relationship(s), "
                    + "{} coverage entries, {} problem(s)", completion.run(), completed.pending() ? "received" : completed.status(),
                    completion.outcome(), completion.consistency(), completion.batchCount(), completion.objectCount(),
                    completion.relationshipCount(), completion.coverage().size(), completion.problems().size());
        }
        if (completed.pending()) {
            received.run();
        }
        return completed;
    }
}
