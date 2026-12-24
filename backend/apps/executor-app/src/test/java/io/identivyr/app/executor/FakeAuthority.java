package io.identivyr.app.executor;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsExchange;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.ExecutionGrant;
import io.identivyr.approval.GrantSigner;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.platform.security.ServiceIdentity;
import io.identivyr.testsupport.TestServicePki.Store;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.UnaryOperator;
import tools.jackson.databind.json.JsonMapper;

/**
 * A stand-in for the Approval Authority with the channel agreed with M4-A: mutual TLS, a grant named by the executor,
 * no new grant while an attempt has no final outcome. Approval itself is not simulated: every operation given to it
 * counts as approved. A test can make it send wrong grants.
 */
final class FakeAuthority extends LocalHttps {

    static final String IDENTITY = "spiffe://identivyr.lab/approval-authority";
    static final String EXECUTOR = "spiffe://identivyr.lab/executor/kubernetes";
    static final String KEY_ID = "grant-1";
    static final KeyPair KEY = keyPair();
    private static final JsonMapper JSON = JsonMapper.builder().build();

    static final class Attempt {
        final ExecutionGrant grant;
        final String token;
        AttemptOutcome outcome;
        boolean ended;
        final List<AttemptOutcome> reports = new ArrayList<>();

        Attempt(ExecutionGrant grant, String token) {
            this.grant = grant;
            this.token = token;
        }
    }

    private final LinkedHashMap<UUID, RoleBindingDeletion> operations = new LinkedHashMap<>();
    private final Map<UUID, List<Attempt>> attempts = new LinkedHashMap<>();
    final List<String> tokens = new ArrayList<>();
    /** Another status answers every report, and nothing is recorded. */
    int reportStatus = 204;
    /** The work does not say whether an attempt is open. */
    boolean openMissing;
    boolean halted;
    boolean listNothing;
    int workStatus = 200;
    /** The work carries the document of this operation instead of its own. */
    RoleBindingDeletion listedDocument;
    boolean down;
    Duration lifetime = Duration.ofSeconds(60);
    /** Changes the token or the document on its way out. */
    UnaryOperator<Map<String, String>> tamper = UnaryOperator.identity();
    /** Refuses every report with this code. */
    String refuseReports;
    /** Refuses every request for a grant with this code. */
    String refuseGrants;
    /** The first requests for a grant, before {@link #refuseGrants} applies. */
    int grantsBeforeRefusal;
    /** An authority whose clock is behind: a grant that has ended is confirmed. */
    boolean confirmsEnded;
    /** Every request for a grant, repeated ones included. */
    int grantRequests;

    FakeAuthority(Store key, Store clientTrust) throws Exception {
        super(key, clientTrust);
    }

    synchronized FakeAuthority approve(RoleBindingDeletion operation) {
        operations.put(operation.operationId(), operation);
        attempts.put(operation.operationId(), new ArrayList<>());
        return this;
    }

    /** Every grant issued so far has ended. */
    synchronized void endGrants() {
        attempts.values().forEach(all -> all.forEach(a -> a.ended = true));
    }

    /** The work names this operation after the others. */
    synchronized void listLast(RoleBindingDeletion operation) {
        operations.putLast(operation.operationId(), operation);
    }

    synchronized List<Attempt> attempts(RoleBindingDeletion operation) {
        return List.copyOf(attempts.get(operation.operationId()));
    }

    /** The outcomes reported for each attempt, in order. */
    synchronized List<List<AttemptOutcome>> reports(RoleBindingDeletion operation) {
        return attempts.get(operation.operationId()).stream().map(a -> List.copyOf(a.reports)).toList();
    }

    @Override
    Reply answer(HttpExchange exchange, String request, String body) throws Exception {
        String peer = ServiceIdentity.of((X509Certificate) ((HttpsExchange) exchange).getSSLSession().getPeerCertificates()[0]).orElse("");
        if (!peer.equals(EXECUTOR)) {
            return error(404, "not_found");
        }
        if (down) {
            return error(503, "unavailable");
        }
        if (request.equals("GET /service/v1/work")) {
            List<Object> work = new ArrayList<>();
            operations.forEach((id, operation) -> {
                if (listNothing) {
                    return;
                }
                Attempt last = last(id);
                boolean open = last != null && (last.outcome == null || !last.outcome.concludes() && last.outcome == AttemptOutcome.UNKNOWN);
                if (last != null && last.outcome != null && last.outcome.concludes() || halted && !open) {
                    return;
                }
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("operationId", id);
                item.put("digest", operation.digest());
                item.put("document", document(listedDocument != null ? listedDocument : operation));
                Map<String, Object> attempt = new LinkedHashMap<>();
                if (open) {
                    attempt.put("grantId", last.grant.grantId());
                    attempt.put("outcome", last.outcome);
                }
                if (!openMissing) {
                    item.put("open", open ? attempt : null);
                }
                work.add(item);
            });
            return new Reply(workStatus, JSON.writeValueAsString(Map.of("operations", work)));
        }
        String[] parts = request.split("/");
        UUID operationId = UUID.fromString(parts[4]);
        UUID grantId = UUID.fromString(parts[6]);
        RoleBindingDeletion operation = operations.get(operationId);
        Attempt last = last(operationId);
        if (request.endsWith("/outcome")) {
            if (refuseReports != null) {
                return error(409, refuseReports);
            }
            if (reportStatus != 204) {
                return new Reply(reportStatus, "");
            }
            AttemptOutcome outcome = AttemptOutcome.valueOf(JSON.readTree(body).path("outcome").asString());
            if (last == null || !last.grant.grantId().equals(grantId)) {
                return error(404, "not_found");
            }
            if (last.outcome != null && last.outcome != outcome && !outcome.mayReplace(last.outcome)) {
                return error(409, "outcome_final");
            }
            last.outcome = outcome;
            last.reports.add(outcome);
            return new Reply(204, "");
        }
        grantRequests++;
        if (halted || refuseGrants != null && grantRequests > grantsBeforeRefusal) {
            return error(409, halted ? "halted" : refuseGrants);
        }
        Instant now = Instant.now();
        boolean repeated = last != null && last.grant.grantId().equals(grantId);
        if (repeated && !confirmsEnded && (last.ended || !now.isBefore(last.grant.expiresAt()))) {
            return error(409, "grant_ended");
        }
        if (!repeated) {
            if (last != null && last.outcome != AttemptOutcome.NOT_APPLIED) {
                return error(409, "attempt_open");
            }
            last = issue(operation, grantId, now);
        }
        return new Reply(repeated ? 200 : 201,
                JSON.writeValueAsString(tamper.apply(Map.of("grant", last.token, "document", document(operation)))));
    }

    /** A grant that an earlier run received and did not record. */
    synchronized void issue(RoleBindingDeletion operation) {
        issue(operation, UUID.randomUUID(), Instant.now());
    }

    private Attempt issue(RoleBindingDeletion operation, UUID grantId, Instant now) {
        UUID operationId = operation.operationId();
        Instant issued = now.truncatedTo(ChronoUnit.SECONDS);
        ExecutionGrant grant = new ExecutionGrant(grantId, IDENTITY, operation.executor(), operationId, operation.digest(),
                operation.requester(), "person-2", attempts.get(operationId).size() + 1, issued, issued.plus(lifetime));
        Attempt attempt = new Attempt(grant, new GrantSigner(KEY_ID, KEY.getPrivate()).sign(grant));
        attempts.get(operationId).add(attempt);
        tokens.add(attempt.token);
        return attempt;
    }

    private Attempt last(UUID operationId) {
        List<Attempt> all = attempts.get(operationId);
        return all == null || all.isEmpty() ? null : all.getLast();
    }

    static String document(RoleBindingDeletion operation) {
        return new String(operation.canonicalBytes(), StandardCharsets.US_ASCII);
    }

    private static Reply error(int status, String code) {
        return new Reply(status, "{\"error\":\"" + code + "\"}");
    }

    static KeyPair keyPair() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
