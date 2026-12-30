package io.identivyr.app.core.observation;

import io.identivyr.app.core.audit.CorrelationIdFilter;
import io.identivyr.app.core.observation.JdbcObservationStore.Completed;
import io.identivyr.app.core.observation.JdbcObservationStore.ObservationStoreUnavailableException;
import io.identivyr.app.core.observation.JdbcObservationStore.Stored;
import io.identivyr.observation.InvalidObservationException;
import io.identivyr.observation.ObservationWireFormat;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The observation-ingest API (M1.1), served only on the mutual-TLS ingest listener and only to
 * authenticated read planes ({@link ObservationIngestConfiguration}).
 *
 * <ul>
 *   <li>{@code PUT /service/v1/observation-runs/{run}}: open a run;
 *   <li>{@code PUT /service/v1/observation-runs/{run}/batches/{sequence}}: deliver a batch;
 *   <li>{@code PUT /service/v1/observation-runs/{run}/completion}: hand over the completion. {@code 202}
 *       means received and <b>not published yet</b>; the same request again asks for the outcome, which is
 *       {@code 200} once the run is published and {@code 403} or {@code 409 publication-failed} if it was
 *       rejected (ADR-047). A failed discovery has nothing to publish and is closed at once.
 * </ul>
 *
 * <p>Every call is idempotent ({@code 201} first time, {@code 200} for the same content again,
 * {@code 409} for different content). Bodies must be {@code application/json} with a declared
 * length within the configured limit; they are parsed by Jackson with strict limits (depth, string
 * and number length, duplicate keys, trailing content) and then decoded strictly by
 * {@link ObservationWireFormat}. Responses hold a status or error code only, never content.
 */
@RestController
public class ObservationIngestController {

    public static final String RUNS = "/service/v1/observation-runs";
    private static final Logger LOG = LoggerFactory.getLogger(ObservationIngestController.class);

    private final ObservationIngestService service;
    private final ObservationIngestListener listener;
    private final int maxRequestBytes;
    private final JsonMapper json;

    public ObservationIngestController(ObservationIngestService service, ObservationIngestListener listener,
            ObservationIngestProperties properties) {
        this.service = service;
        this.listener = listener;
        this.maxRequestBytes = properties.maxRequestBytes();
        JsonFactory factory = JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(16)
                        .maxStringLength(8192)
                        .maxNumberLength(20)
                        .maxNameLength(128)
                        .maxDocumentLength(properties.maxRequestBytes())
                        .build())
                .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .build();
        this.json = JsonMapper.builder(factory)
                .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                .disable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
                .build();
    }

    @PutMapping(RUNS + "/{run}")
    public ResponseEntity<String> start(@PathVariable String run, HttpServletRequest request, Authentication peer) {
        guard(request);
        Stored stored = service.start(peer.getName(), run, ObservationWireFormat.decodeRunStart(body(request)));
        return stored(stored);
    }

    @PutMapping(RUNS + "/{run}/batches/{sequence}")
    public ResponseEntity<String> batch(@PathVariable String run, @PathVariable String sequence, HttpServletRequest request,
            Authentication peer) {
        guard(request);
        int number;
        try {
            number = Integer.parseInt(sequence);
        } catch (NumberFormatException e) {
            throw IngestRejection.badRequest("invalid-sequence");
        }
        Stored stored = service.batch(peer.getName(), run, number, ObservationWireFormat.decodeBatch(body(request)));
        return stored(stored);
    }

    @PutMapping(RUNS + "/{run}/completion")
    public ResponseEntity<String> complete(@PathVariable String run, HttpServletRequest request, Authentication peer) {
        guard(request);
        Completed completed = service.complete(peer.getName(), run, ObservationWireFormat.decodeCompletion(body(request)));
        return ResponseEntity.status(completed.pending() ? 202 : completed.duplicate() ? 200 : 201).contentType(MediaType.APPLICATION_JSON)
                .body("{\"status\":\"" + completed.status() + "\"}");
    }

    /** Defence in depth: this API exists only on the ingest listener, whatever the security chain says. */
    private void guard(HttpServletRequest request) {
        if (!listener.isIngestRequest(request)) {
            throw new IngestRejection(404, "not-found");
        }
    }

    private Object body(HttpServletRequest request) {
        if (request.getContentType() == null
                || !MediaType.APPLICATION_JSON.isCompatibleWith(MediaType.parseMediaType(request.getContentType()))) {
            throw new IngestRejection(415, "json-required");
        }
        long length = request.getContentLengthLong();
        if (length < 0) {
            throw new IngestRejection(411, "length-required");
        }
        if (length > maxRequestBytes) {
            throw new IngestRejection(413, "too-large");
        }
        byte[] bytes;
        try (InputStream in = request.getInputStream()) {
            bytes = in.readNBytes(maxRequestBytes + 1);
        } catch (IOException e) {
            throw IngestRejection.badRequest("unreadable-body");
        }
        if (bytes.length > maxRequestBytes || bytes.length != length) {
            throw IngestRejection.badRequest("length-mismatch");
        }
        try {
            return json.readValue(bytes, Object.class);
        } catch (JacksonException e) {
            throw IngestRejection.badRequest("malformed-json");
        }
    }

    private static ResponseEntity<String> stored(Stored stored) {
        return ResponseEntity.status(stored == Stored.CREATED ? 201 : 200).contentType(MediaType.APPLICATION_JSON)
                .body("{\"status\":\"" + (stored == Stored.CREATED ? "created" : "duplicate") + "\"}");
    }

    private static ResponseEntity<String> error(int status, String code) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body("{\"error\":\"" + code + "\"}");
    }

    @ExceptionHandler(IngestRejection.class)
    ResponseEntity<String> rejected(IngestRejection e) {
        LOG.info("Observation delivery rejected: {} {}", e.status(), e.code());
        return error(e.status(), e.code());
    }

    @ExceptionHandler(InvalidObservationException.class)
    ResponseEntity<String> invalid(InvalidObservationException e) {
        // The message names the rule, never the value.
        LOG.info("Observation delivery rejected: 422 contract violation ({})", e.getMessage());
        return error(422, "contract-violation");
    }

    @ExceptionHandler(ObservationStoreUnavailableException.class)
    ResponseEntity<String> unavailable(ObservationStoreUnavailableException e, HttpServletRequest request) {
        String id = CorrelationIdFilter.of(request);
        LOG.warn("Observation delivery failed: {}, correlation id {}", e.getMessage(), id);
        return ResponseEntity.status(503).header(CorrelationIdFilter.HEADER, id).contentType(MediaType.APPLICATION_JSON)
                .body("{\"error\":\"store-unavailable\"}");
    }
}
