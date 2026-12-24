package io.identivyr.app.executor;

import static io.identivyr.app.executor.ExecutorHarness.operation;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import io.identivyr.app.executor.ExecutorHarness.Run;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.GrantSigner;
import io.identivyr.approval.RoleBindingDeletion;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The gates of M4-B with stand-ins for the authority and the cluster, and the real ledger database. */
class ExecutorIT {

    private ExecutorHarness lab;

    @BeforeEach
    void start() throws Exception {
        lab = new ExecutorHarness();
    }

    @AfterEach
    void stop() {
        lab.close();
    }

    private RoleBindingDeletion approved() {
        return approved(operation());
    }

    private RoleBindingDeletion approved(RoleBindingDeletion operation) {
        lab.authority.approve(operation);
        return operation;
    }

    /** An approved operation whose binding exists as approved. */
    private RoleBindingDeletion present() {
        RoleBindingDeletion operation = approved();
        lab.cluster.put(operation);
        return operation;
    }

    private void ended(RoleBindingDeletion operation, String history, AttemptOutcome... reports) {
        assertThat(lab.history(operation)).containsExactly(history);
        assertThat(lab.authority.reports(operation)).containsExactly(List.of(reports));
    }

    // --- The approved deletion ------------------------------------------------------------------

    @Test
    @DisplayName("An approved binding is deleted once, by UID and version; the next run does nothing")
    void deletes() throws Exception {
        RoleBindingDeletion operation = present();
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deleted).containsExactly(operation.uid());
        ended(operation, "CLAIMED APPLYING APPLIED", AttemptOutcome.APPLIED);
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deletionsSent()).isOne();
    }

    @Test
    @DisplayName("Names that need encoding stay one path segment")
    void encodesNames() throws Exception {
        RoleBindingDeletion operation = approved(operation("payments", "ci:deploy?x=1#a+b;c&\"\\<b>", "edit", "ci", "deployer", FakeCluster.UID));
        lab.cluster.put(operation);
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deleted).containsExactly(operation.uid());
    }

    @Test
    @DisplayName("Several operations in one run are independent")
    void several() throws Exception {
        RoleBindingDeletion first = present();
        RoleBindingDeletion gone = approved();
        RoleBindingDeletion last = present();
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deleted).containsExactly(first.uid(), last.uid());
        ended(gone, "CLAIMED FOUND_ABSENT", AttemptOutcome.FOUND_ABSENT);
    }

    // --- Gate 1: grants ---------------------------------------------------------------------------

    @Test
    @DisplayName("Gate 1: a forged, altered, foreign or mismatched grant is never used")
    void wrongGrants() throws Exception {
        RoleBindingDeletion operation = present();
        RoleBindingDeletion other = operation();
        Map<String, java.util.function.UnaryOperator<Map<String, String>>> cases = new HashMap<>();
        cases.put("BAD_SIGNATURE", m -> with(m, "grant", resigned(operation, m, FakeAuthority.EXECUTOR, FakeAuthority.IDENTITY,
                FakeAuthority.KEY_ID, true, null)));
        cases.put("UNKNOWN_KEY", m -> with(m, "grant", resigned(operation, m, FakeAuthority.EXECUTOR, FakeAuthority.IDENTITY, "grant-9", false, null)));
        cases.put("WRONG_EXECUTOR", m -> with(m, "grant", resigned(operation, m, "spiffe://identivyr.lab/executor/other",
                FakeAuthority.IDENTITY, FakeAuthority.KEY_ID, false, null)));
        cases.put("WRONG_ISSUER", m -> with(m, "grant", resigned(operation, m, FakeAuthority.EXECUTOR, "spiffe://identivyr.lab/core",
                FakeAuthority.KEY_ID, false, null)));
        cases.put("not the one asked for", m -> with(m, "grant", resigned(operation, m, FakeAuthority.EXECUTOR, FakeAuthority.IDENTITY,
                FakeAuthority.KEY_ID, false, UUID.randomUUID())));
        cases.put("OPERATION_MISMATCH", m -> with(m, "document", FakeAuthority.document(other)));
        cases.put("document refused", m -> with(m, "document", m.get("document") + " "));
        cases.put("grant refused: NOT_YET_VALID", m -> with(m, "grant", claims(m.get("grant"), "\"iat\":", 30)));
        cases.put("grant refused: MALFORMED", m -> with(m, "grant", claims(m.get("grant"), "person-2", 0)));
        cases.put("the grant is not the one asked for", m -> Map.of("document", FakeAuthority.document(other), "grant", grantFor(operation, other)));
        cases.put("MALFORMED", m -> with(m, "grant", m.get("grant") + "."));
        for (var c : cases.entrySet()) {
            lab.authority.tamper = c.getValue();
            Run run = lab.execute();
            assertThat(run.output()).as(c.getKey()).contains(c.getKey());
            assertThat(run.status()).as(c.getKey()).isEqualTo(Executor.Result.AUTHORITY.status());
        }
        assertThat(lab.cluster.requests).isEmpty();
        assertThat(lab.history(operation)).isEmpty();
        // The same open grant, unaltered, is still good: refusing it consumed nothing.
        lab.authority.tamper = m -> m;
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.authority.attempts(operation)).hasSize(1);
        assertThat(lab.cluster.deleted).containsExactly(operation.uid());
    }

    @Test
    @DisplayName("The signing key is replaced: while both keys are configured both sign, then only the new one")
    void signingKeyReplaced() throws Exception {
        KeyPair next = FakeAuthority.keyPair();
        RoleBindingDeletion before = present();
        RoleBindingDeletion after = operation();
        java.util.function.UnaryOperator<Map<String, String>> replaced = m -> {
            var g = lab.authority.attempts(after).getLast().grant;
            return with(m, "grant", new GrantSigner("grant-2", next.getPrivate()).sign(g));
        };
        lab.set("authority.key.grant-2", lab.key(next.getPublic()).toString());
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deleted).containsExactly(before.uid());

        approved(after);
        lab.cluster.put(after);
        lab.authority.tamper = replaced;
        lab.set("authority.key.grant-2", null);
        assertThat(lab.execute().output()).as("the new key, not configured yet").contains("grant refused: UNKNOWN_KEY");
        lab.set("authority.key.grant-2", lab.key(next.getPublic()).toString());
        lab.set("authority.key." + FakeAuthority.KEY_ID, null);
        lab.authority.tamper = m -> m;
        assertThat(lab.execute().output()).as("the old key, no longer configured").contains("grant refused: UNKNOWN_KEY");
        lab.authority.tamper = replaced;
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deleted).containsExactly(before.uid(), after.uid());
    }

    private static Map<String, String> with(Map<String, String> message, String key, String value) {
        Map<String, String> changed = new HashMap<>(message);
        changed.put(key, value);
        return changed;
    }

    /** Correctly signed claims that {@code GrantSigner} would not sign: all times moved, or the approver made the requester. */
    private static String claims(String token, String what, long seconds) {
        try {
            String[] parts = token.split("\\.");
            String claims = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.US_ASCII);
            String changed = claims.replace("person-2", seconds == 0 ? "person-1" : "person-2");
            for (String time : List.of("iat", "exp")) {
                var m = java.util.regex.Pattern.compile("\"" + time + "\":(\\d+)").matcher(changed);
                changed = m.replaceFirst(r -> "\"" + time + "\":" + (Long.parseLong(r.group(1)) + seconds));
            }
            assertThat(changed).contains(seconds == 0 ? "\"approver\":\"person-1\"" : what).isNotEqualTo(claims);
            String input = parts[0] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(changed.getBytes(StandardCharsets.US_ASCII));
            Signature signature = Signature.getInstance("Ed25519");
            signature.initSign(FakeAuthority.KEY.getPrivate());
            signature.update(input.getBytes(StandardCharsets.US_ASCII));
            return input + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature.sign());
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A valid grant with the identifier asked for, but for another operation. */
    private String grantFor(RoleBindingDeletion asked, RoleBindingDeletion other) {
        var g = lab.authority.attempts(asked).getLast().grant;
        return new GrantSigner(FakeAuthority.KEY_ID, FakeAuthority.KEY.getPrivate()).sign(new io.identivyr.approval.ExecutionGrant(g.grantId(),
                g.issuer(), g.executor(), other.operationId(), other.digest(), other.requester(), g.approver(), 1, g.issuedAt(), g.expiresAt()));
    }

    /** A grant like the one in the message, with other claims or another key. */
    private String resigned(RoleBindingDeletion operation, Map<String, String> message, String executor, String issuer, String keyId,
            boolean otherKey, UUID grantId) {
        var g = lab.authority.attempts(operation).getLast().grant;
        var grant = new io.identivyr.approval.ExecutionGrant(grantId != null ? grantId : g.grantId(), issuer, executor, g.operationId(),
                g.operationDigest(), g.requester(), g.approver(), g.attempt(), g.issuedAt(), g.expiresAt());
        return new GrantSigner(keyId, (otherKey ? FakeAuthority.keyPair() : FakeAuthority.KEY).getPrivate()).sign(grant);
    }

    @Test
    @DisplayName("Gate 1: a grant already used, for this or another operation, is not used again")
    void replayedGrant() throws Exception {
        RoleBindingDeletion operation = present();
        assertThat(lab.execute().status()).isZero();
        String used = lab.authority.tokens.getFirst();
        lab.cluster.put(operation);
        // A hostile authority that offers the finished operation again, with the old grant.
        lab.authority.approve(operation).tamper = m -> with(m, "grant", used);
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.cluster.deletionsSent()).isOne();
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING APPLIED");
    }

    @Test
    @DisplayName("Gate 1: an expired operation, and a grant that expires while the target is read, delete nothing")
    void expired() throws Exception {
        RoleBindingDeletion late = approved(operation("payments", "late", "edit", "ci", "deployer", FakeCluster.UID, "uid-late",
                Instant.now().minusSeconds(5)));
        lab.cluster.put(late);
        assertThat(lab.execute().output()).contains("OPERATION_EXPIRED");
        assertThat(lab.cluster.requests).isEmpty();

        lab.close();
        lab = new ExecutorHarness();
        RoleBindingDeletion operation = present();
        lab.authority.lifetime = Duration.ofSeconds(8);
        lab.authority.confirmsEnded = true;
        lab.set("kubernetes.timeout", "PT10S");
        lab.set("executor.quiet-period", "PT10S");
        var hold = lab.cluster.holdAt("GET " + FakeCluster.BINDINGS, false);
        var run = CompletableFuture.supplyAsync(this::executeUnchecked);
        hold.await();
        Thread.sleep(8500);
        hold.release();
        assertThat(run.get().output()).contains("grant no longer valid: EXPIRED");
        assertThat(lab.cluster.deletionsSent()).isZero();
        ended(operation, "CLAIMED APPLYING NOT_APPLIED", AttemptOutcome.NOT_APPLIED);
    }

    private Run executeUnchecked() {
        try {
            return lab.execute();
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    // --- Gate 2: the target ---------------------------------------------------------------------

    static Stream<Map<String, Object>> changes() {
        return Stream.of(Map.of("uid", "another-uid"),
                Map.of("roleRef", Map.of("apiGroup", "rbac.authorization.k8s.io", "kind", "ClusterRole", "name", "admin")),
                Map.of("roleRef", Map.of("apiGroup", "rbac.authorization.k8s.io", "kind", "Role", "name", "edit")),
                Map.of("subjects", List.of(FakeCluster.subject("ci", "deployer"), FakeCluster.subject("ci", "second"))),
                Map.of("subjects", List.of(FakeCluster.subject("ci", "other"))),
                Map.of("subjects", List.of()));
    }

    @ParameterizedTest
    @MethodSource("changes")
    @DisplayName("Gate 2: a binding that is not exactly the approved one is left alone")
    void changedTarget(Map<String, Object> change) throws Exception {
        RoleBindingDeletion operation = approved();
        lab.cluster.put(operation, change);
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deletionsSent()).isZero();
        ended(operation, "CLAIMED PRECONDITION_CHANGED", AttemptOutcome.PRECONDITION_CHANGED);
    }

    @Test
    @DisplayName("Gate 2: another cluster is refused, whatever it holds")
    void otherCluster() throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.uid = "another-cluster";
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deletionsSent()).isZero();
        ended(operation, "CLAIMED PRECONDITION_CHANGED", AttemptOutcome.PRECONDITION_CHANGED);
    }

    static Stream<RoleBindingDeletion> forbidden() {
        return Stream.of(operation("kube-system", "x", "edit", "ci", "deployer", FakeCluster.UID),
                operation("identivyr-system", "x", "edit", "ci", "deployer", FakeCluster.UID),
                operation("shipping", "x", "edit", "ci", "deployer", FakeCluster.UID),
                operation("payments", "identivyr-discovery", "edit", "ci", "deployer", FakeCluster.UID),
                operation("payments", "Identivyr-Discovery", "edit", "ci", "deployer", FakeCluster.UID),
                operation("payments", "x", "identivyr-discovery-namespace", "ci", "deployer", FakeCluster.UID),
                operation("payments", "x", "edit", "identivyr-system", "deployer", FakeCluster.UID),
                operation("payments", "x", "edit", "kube-system", "deployer", FakeCluster.UID),
                operation("payments", "x", "edit", "ci", "identivyr-discovery", FakeCluster.UID));
    }

    @ParameterizedTest
    @MethodSource("forbidden")
    @DisplayName("Gate 2, T28: a protected or uncovered target is refused although approved, and the cluster is not even asked")
    void protectedTarget(RoleBindingDeletion operation) throws Exception {
        approved(operation);
        lab.cluster.put(operation);
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.requests).isEmpty();
        ended(operation, "CLAIMED REFUSED", AttemptOutcome.REFUSED);
    }

    @Test
    @DisplayName("T28: an ordinary name does not hide IDENTIVYR's own access: the subject and its namespace decide")
    void protectedSubject() throws Exception {
        lab.set("kubernetes.protected-namespaces", "platform");
        RoleBindingDeletion renamed = approved(operation("payments", "monitoring", "view", "platform", "reader", FakeCluster.UID));
        RoleBindingDeletion usual = approved(operation("payments", "metrics", "view", "identivyr-system", "reader", FakeCluster.UID));
        lab.cluster.put(renamed);
        lab.cluster.put(usual);
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.requests).isEmpty();
        ended(renamed, "CLAIMED REFUSED", AttemptOutcome.REFUSED);
        ended(usual, "CLAIMED REFUSED", AttemptOutcome.REFUSED);
        lab.set("kubernetes.protected-namespaces", "payments");
        assertThat(lab.execute().status()).as("a protected namespace cannot be covered").isEqualTo(ExecutorCommands.CONFIGURATION_ERROR);
    }

    @Test
    @DisplayName("A binding held by a finalizer is refused: the cluster would acknowledge the deletion and keep the access")
    void finalizer() throws Exception {
        for (Map<String, Object> held : List.<Map<String, Object>>of(Map.of("finalizers", List.of("example.org/keep")),
                Map.of("deletionTimestamp", "2026-12-23T10:00:00Z"))) {
            RoleBindingDeletion operation = approved();
            lab.cluster.put(operation, held);
            assertThat(lab.execute().status()).isZero();
            ended(operation, "CLAIMED REFUSED", AttemptOutcome.REFUSED);
        }
        assertThat(lab.cluster.deletionsSent()).isZero();
    }

    @Test
    @DisplayName("ST10: a change between the read and the deletion is refused by the cluster itself")
    void changedAfterRead() throws Exception {
        RoleBindingDeletion recreated = present();
        lab.cluster.beforeDelete = () -> lab.cluster.put(recreated, Map.of("uid", "new-uid"));
        assertThat(lab.execute().status()).isZero();
        ended(recreated, "CLAIMED APPLYING PRECONDITION_CHANGED", AttemptOutcome.PRECONDITION_CHANGED);

        RoleBindingDeletion removed = present();
        lab.cluster.beforeDelete = () -> lab.cluster.remove(removed);
        assertThat(lab.execute().status()).isZero();
        ended(removed, "CLAIMED APPLYING FOUND_ABSENT", AttemptOutcome.FOUND_ABSENT);

        // Only the version moved: still the approved binding, so another grant may follow.
        RoleBindingDeletion touched = present();
        lab.cluster.beforeDelete = () -> lab.cluster.put(touched, Map.of("resourceVersion", "101"));
        assertThat(lab.execute().status()).isZero();
        ended(touched, "CLAIMED APPLYING NOT_APPLIED", AttemptOutcome.NOT_APPLIED);
        assertThat(lab.cluster.deleted).isEmpty();
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deleted).containsExactly(touched.uid());
        assertThat(lab.history(touched)).containsExactly("CLAIMED APPLYING NOT_APPLIED", "CLAIMED APPLYING APPLIED");
    }

    // --- Gate 4: uncertain answers --------------------------------------------------------------

    @Test
    @DisplayName("Gate 4, ST19: a lost answer after a successful deletion is UNKNOWN, then FOUND_ABSENT, never APPLIED")
    void lostAnswer() throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.loseAnswer = true;
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        ended(operation, "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
        assertThat(lab.execute().status()).isZero();
        ended(operation, "CLAIMED APPLYING UNKNOWN FOUND_ABSENT", AttemptOutcome.UNKNOWN, AttemptOutcome.FOUND_ABSENT);
        assertThat(lab.cluster.deletionsSent()).isOne();
    }

    @Test
    @DisplayName("Gate 4: after a lost answer, a new binding of the same name means that the approved one is gone, not that nothing was changed")
    void recreatedAfterLostAnswer() throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.loseAnswer = true;
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        lab.cluster.put(operation, Map.of("uid", "new-uid"));
        assertThat(lab.execute().status()).isZero();
        ended(operation, "CLAIMED APPLYING UNKNOWN FOUND_ABSENT", AttemptOutcome.UNKNOWN, AttemptOutcome.FOUND_ABSENT);
        assertThat(lab.cluster.has(operation)).as("the new binding").isTrue();
        assertThat(lab.cluster.deletionsSent()).isOne();
    }

    @Test
    @DisplayName("Gate 4: after an uncertain deletion, the same binding with another role or subject was not deleted; another cluster settles nothing")
    void changedAfterUncertainDeletion() throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.overrides.put("DELETE ", new LocalHttps.Reply(500, ""));
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        lab.cluster.uid = "another-cluster";
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN");
        lab.cluster.uid = FakeCluster.UID;
        lab.cluster.put(operation, Map.of("name", "another-binding"));
        assertThat(lab.execute().status()).as("an answer about another object").isEqualTo(Executor.Result.UNSETTLED.status());
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN");
        lab.cluster.put(operation, Map.of("subjects", List.of(FakeCluster.subject("ci", "other"))));
        assertThat(lab.execute().status()).isZero();
        ended(operation, "CLAIMED APPLYING UNKNOWN PRECONDITION_CHANGED", AttemptOutcome.UNKNOWN, AttemptOutcome.PRECONDITION_CHANGED);
    }

    static Stream<LocalHttps.Reply> unclear() {
        return Stream.of(new LocalHttps.Reply(202, FakeCluster.status("Success", null, "x", "x")),
                new LocalHttps.Reply(200, FakeCluster.status("Success", null, "x", "another-uid")),
                new LocalHttps.Reply(200, "{\"kind\":\"RoleBinding\"}"), new LocalHttps.Reply(200, "not json"),
                new LocalHttps.Reply(302, ""), new LocalHttps.Reply(500, ""), new LocalHttps.Reply(504, ""),
                // The API server's own Status, with codes that say nothing about what was done.
                new LocalHttps.Reply(202, FakeCluster.status("Failure", "Accepted", "x", null)),
                new LocalHttps.Reply(408, FakeCluster.status("Failure", "Timeout", "x", null)),
                new LocalHttps.Reply(503, FakeCluster.status("Failure", "ServiceUnavailable", "x", null)),
                new LocalHttps.Reply(504, FakeCluster.status("Failure", "Timeout", "x", null)));
    }

    @ParameterizedTest
    @MethodSource("unclear")
    @DisplayName("Gate 4: an answer that does not acknowledge this very object is never taken as a deletion")
    void unclearAnswer(LocalHttps.Reply reply) throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.deletionReply = reply;
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        assertThat(lab.execute().status()).isZero();
        ended(operation, "CLAIMED APPLYING UNKNOWN FOUND_ABSENT", AttemptOutcome.UNKNOWN, AttemptOutcome.FOUND_ABSENT);
    }

    @Test
    @DisplayName("Gate 4: naming the approved UID is not enough: it must be a Status, and a success")
    void acknowledgementOfTheRightObject() throws Exception {
        for (String part : List.of("\"Status\"", "\"Success\"")) {
            RoleBindingDeletion operation = present();
            lab.cluster.deletionReply = new LocalHttps.Reply(200,
                    FakeCluster.status("Success", null, operation.name(), operation.uid()).replace(part, "\"Other\""));
            assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
            assertThat(lab.execute().status()).isZero();
            ended(operation, "CLAIMED APPLYING UNKNOWN FOUND_ABSENT", AttemptOutcome.UNKNOWN, AttemptOutcome.FOUND_ABSENT);
        }
    }

    @Test
    @DisplayName("Gate 4: a binding still there after an uncertain deletion is NOT_APPLIED only after the quiet period, and nothing new starts before")
    void quietPeriod() throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.overrides.put("DELETE ", new LocalHttps.Reply(500, ""));
        lab.set("executor.quiet-period", "PT5S");
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        lab.cluster.overrides.clear();
        RoleBindingDeletion second = present();
        assertThat(lab.execute().output()).contains("too early to conclude");
        assertThat(lab.authority.attempts(second)).isEmpty();
        lab.authority.listLast(operation);
        assertThat(lab.execute().status()).as("whatever the order of the work").isEqualTo(Executor.Result.UNSETTLED.status());
        assertThat(lab.authority.attempts(second)).isEmpty();
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN");
        Thread.sleep(5100);
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN NOT_APPLIED", "CLAIMED APPLYING APPLIED");
        assertThat(lab.cluster.deleted).containsExactlyInAnyOrder(operation.uid(), second.uid());
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 401, 403, 422, 429})
    @DisplayName("A deletion the cluster refused changed nothing")
    void refusedDeletion(int status) throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.overrides.put("DELETE ", new LocalHttps.Reply(status, FakeCluster.status("Failure", "Refused", operation.name(), null)));
        assertThat(lab.execute().status()).isZero();
        ended(operation, "CLAIMED APPLYING NOT_APPLIED", AttemptOutcome.NOT_APPLIED);
    }

    @Test
    @DisplayName("A refusal that is not the API server's own says nothing: the request may have been passed on")
    void refusedBySomethingElse() throws Exception {
        for (String body : List.of("{}", "<html>Forbidden</html>", FakeCluster.status("Success", null, "any", null))) {
            RoleBindingDeletion operation = present();
            lab.cluster.overrides.put("DELETE ", new LocalHttps.Reply(403, body));
            assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
            ended(operation, "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
            lab.cluster.overrides.clear();
            settleLater();
        }
    }

    /** What happens while the connection for the deletion is being opened: after every check, before anything is sent. */
    private RoleBindingDeletion whileConnecting(org.assertj.core.api.ThrowableAssert.ThrowingCallable event) throws Exception {
        RoleBindingDeletion operation = present();
        lab.set("kubernetes.timeout", "PT10S");
        lab.set("executor.quiet-period", "PT10S");
        lab.cluster.closeAfterEach = true;
        lab.cluster.connecting = n -> {
            if (n == 3) { // After the cluster's identity and the binding.
                assertThatCode(event).doesNotThrowAnyException();
            }
        };
        return operation;
    }

    @Test
    @DisplayName("A halt while connecting for the deletion still stops it")
    void haltedWhileConnecting() throws Exception {
        RoleBindingDeletion operation = whileConnecting(() -> Files.createFile(lab.haltFile));
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        assertThat(lab.cluster.deletionsSent()).isZero();
        ended(operation, "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
    }

    @Test
    @DisplayName("Gate 1: a grant that ends while connecting for the deletion is not used")
    void expiredWhileConnecting() throws Exception {
        RoleBindingDeletion operation = whileConnecting(() -> Thread.sleep(7500));
        lab.authority.lifetime = Duration.ofSeconds(12); // Counted as 7: the clocks may differ by 5.
        Run run = lab.execute();
        assertThat(run.output()).contains("grant no longer valid: EXPIRED");
        assertThat(run.status()).isEqualTo(Executor.Result.UNSETTLED.status());
        assertThat(lab.cluster.deletionsSent()).isZero();
        ended(operation, "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
    }

    @Test
    @DisplayName("Gate 5: an executor that loses its lock while connecting for the deletion does not send it")
    void lockLostWhileConnecting() throws Exception {
        RoleBindingDeletion operation = whileConnecting(() -> lab.database.superuser(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'identivyr_executor'"));
        assertThat(lab.execute().status()).isEqualTo(ExecutorCommands.LEDGER_UNAVAILABLE);
        assertThat(lab.cluster.deletionsSent()).isZero();
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING");
    }

    @Test
    @DisplayName("Gate 4: a connection that opens after the executor gave up carries no deletion")
    void lateConnection() throws Exception {
        var opened = new CompletableFuture<Void>();
        RoleBindingDeletion operation = whileConnecting(() -> {
            Thread.sleep(3000);
            opened.complete(null);
        });
        lab.set("kubernetes.timeout", "PT2S");
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        opened.get();
        Thread.sleep(500);
        assertThat(lab.cluster.deletionsSent()).isZero();
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN");
    }

    @Test
    @DisplayName("Without any such event the deletion is sent on its own new connection")
    void newConnection() throws Exception {
        RoleBindingDeletion operation = whileConnecting(() -> { });
        assertThat(lab.execute().status()).isZero();
        ended(operation, "CLAIMED APPLYING APPLIED", AttemptOutcome.APPLIED);
    }

    @Test
    @DisplayName("Gate 4: a reading that began within the quiet period does not conclude, however late it ends")
    void slowObservation() throws Exception {
        RoleBindingDeletion operation = present();
        lab.set("kubernetes.timeout", "PT3S");
        lab.set("executor.quiet-period", "PT3S");
        lab.cluster.overrides.put("DELETE ", new LocalHttps.Reply(500, ""));
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        lab.cluster.overrides.clear();
        var identity = lab.cluster.holdAt("GET /api/", true);
        var run = CompletableFuture.supplyAsync(this::executeUnchecked);
        identity.await();
        var binding = lab.cluster.holdAt("GET " + FakeCluster.BINDINGS, true);
        Thread.sleep(1600);
        identity.release();
        binding.await();
        Thread.sleep(1600);
        binding.release();
        assertThat(run.get().output()).contains("too early to conclude");
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN");
    }

    @Test
    @DisplayName("A refused deletion whose target cannot be read again is UNKNOWN: a 404 does not say who removed what")
    void refusedThenUnreadable() throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.beforeDelete = () -> {
            lab.cluster.remove(operation);
            lab.cluster.overrides.put("GET ", new LocalHttps.Reply(503, ""));
        };
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        ended(operation, "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
    }

    static Stream<Map<String, LocalHttps.Reply>> unreadable() {
        String binding = "GET " + FakeCluster.BINDINGS;
        return Stream.of(Map.of("GET /api/", new LocalHttps.Reply(403, "{}")), Map.of("GET /api/", new LocalHttps.Reply(200, "{}")),
                Map.of(binding, new LocalHttps.Reply(500, "")), Map.of(binding, new LocalHttps.Reply(403, "{}")),
                // A 404 that is not the cluster's own statement about this binding.
                Map.of(binding, new LocalHttps.Reply(404, "404 page not found")),
                Map.of(binding, new LocalHttps.Reply(404, FakeCluster.status("Failure", "NotFound", "another", null))),
                Map.of(binding, new LocalHttps.Reply(200, "{\"kind\":\"RoleBinding\",\"kind\":\"RoleBinding\"}")),
                Map.of(binding, new LocalHttps.Reply(200, "x".repeat(2 * 1024 * 1024))));
    }

    @ParameterizedTest
    @MethodSource("unreadable")
    @DisplayName("A target that cannot be read is UNKNOWN: not absent, not deleted")
    void unreadableTarget(Map<String, LocalHttps.Reply> overrides) throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.overrides.putAll(overrides);
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        ended(operation, "CLAIMED UNKNOWN", AttemptOutcome.UNKNOWN);
        assertThat(lab.cluster.deletionsSent()).isZero();
    }

    @Test
    @DisplayName("A 404 counts only as the API server's own NotFound for this RoleBinding")
    void notFoundOfSomethingElse() throws Exception {
        for (String part : List.of("\"Status\"", "\"NotFound\"", "\"rolebindings\"")) {
            RoleBindingDeletion operation = present();
            String body = FakeCluster.status("Failure", "NotFound", operation.name(), null);
            lab.cluster.overrides.put("GET " + FakeCluster.BINDINGS, new LocalHttps.Reply(404, body.replace(part, "\"other\"")));
            assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
            assertThat(lab.history(operation)).containsExactly("CLAIMED UNKNOWN");
            lab.cluster.overrides.clear();
            settleLater();
        }
    }

    @Test
    @DisplayName("An answer that is not this kind of object, or is malformed, is not a reading")
    void notThisKindOfObject() throws Exception {
        String metadata = "\"metadata\":{\"name\":\"kube-system\",\"uid\":\"" + FakeCluster.UID + "\"}}";
        String namespace = "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\"," + metadata;
        for (LocalHttps.Reply reply : List.of(new LocalHttps.Reply(500, namespace),
                new LocalHttps.Reply(200, namespace.replace("\"Namespace\"", "\"Pod\"")),
                new LocalHttps.Reply(200, namespace.replace("\"v1\"", "\"v2\"")),
                new LocalHttps.Reply(200, namespace.replace("kube-system", "default")),
                new LocalHttps.Reply(200, namespace.replace(FakeCluster.UID, "")),
                new LocalHttps.Reply(200, namespace.replace("{\"apiVersion\"", "{\"kind\":\"Pod\",\"apiVersion\"")))) {
            RoleBindingDeletion operation = present();
            lab.cluster.overrides.put("GET /api/", reply);
            assertThat(lab.execute().status()).as("%s", reply).isEqualTo(Executor.Result.UNSETTLED.status());
            lab.cluster.overrides.clear();
            assertThat(lab.history(operation)).containsExactly("CLAIMED UNKNOWN");
            settleLater();
        }
        RoleBindingDeletion operation = approved();
        lab.cluster.put(operation, Map.of("subjects", "none"));
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        assertThat(lab.history(operation)).containsExactly("CLAIMED UNKNOWN");
    }

    /** Runs until the open attempts are settled and everything is carried out. */
    private void settleLater() throws Exception {
        long end = System.nanoTime() + Duration.ofSeconds(20).toNanos();
        while (lab.execute().status() != 0) {
            assertThat(System.nanoTime()).as("%s", lab.log).isLessThan(end);
            Thread.sleep(200);
        }
    }

    // --- Gate 5: two executors ------------------------------------------------------------------

    @Test
    @DisplayName("Gate 5: while one executor works, a second one is refused; one deletion")
    void twoExecutors() throws Exception {
        RoleBindingDeletion operation = present();
        var hold = lab.cluster.holdAt("DELETE ", false);
        lab.set("kubernetes.timeout", "PT30S");
        lab.set("executor.quiet-period", "PT30S");
        var first = CompletableFuture.supplyAsync(this::executeUnchecked);
        hold.await();
        Run second = lab.execute();
        assertThat(second.status()).isEqualTo(ExecutorCommands.LEDGER_UNAVAILABLE);
        assertThat(second.output()).contains("another executor is active");
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING");
        hold.release();
        assertThat(first.get().status()).isZero();
        assertThat(lab.cluster.deletionsSent()).isOne();
    }

    // --- Gate 7: authority, database, halt ------------------------------------------------------

    @Test
    @DisplayName("Gate 7: with the authority down or halted nothing is executed, and an outcome waits to be reported")
    void authorityDown() throws Exception {
        RoleBindingDeletion operation = present();
        lab.authority.down = true;
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        lab.authority.down = false;
        lab.authority.halted = true;
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.requests).isEmpty();

        lab.authority.halted = false;
        lab.cluster.beforeDelete = () -> lab.authority.down = true;
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        ended(operation, "CLAIMED APPLYING APPLIED");
        lab.authority.down = false;
        assertThat(lab.execute().status()).isZero();
        ended(operation, "CLAIMED APPLYING APPLIED", AttemptOutcome.APPLIED);
        assertThat(lab.cluster.deletionsSent()).isOne();
    }

    @Test
    @DisplayName("Gate 7: a server that is not the authority receives nothing")
    void impostor() throws Exception {
        lab.close();
        lab = new ExecutorHarness(ExecutorHarness.Pki.get().impostor);
        present();
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.authority.tokens).isEmpty();
        assertThat(lab.cluster.requests).isEmpty();
    }

    @Test
    @DisplayName("Gate 7: without the database nothing is executed; if it stops before APPLYING is recorded, nothing is deleted")
    void databaseDown() throws Exception {
        RoleBindingDeletion operation = present();
        lab.secret(ExecutorConfiguration.LEDGER_PASSWORD, "wrong");
        assertThat(lab.execute().status()).isEqualTo(ExecutorCommands.LEDGER_UNAVAILABLE);
        lab.secret(ExecutorConfiguration.LEDGER_PASSWORD, lab.database.password);
        assertThat(lab.authority.tokens).isEmpty();

        lab.set("kubernetes.timeout", "PT10S");
        lab.set("executor.quiet-period", "PT10S");
        var hold = lab.cluster.holdAt("GET " + FakeCluster.BINDINGS, false);
        var run = CompletableFuture.supplyAsync(this::executeUnchecked);
        hold.await();
        lab.database.superuser("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'identivyr_executor'");
        hold.release();
        assertThat(run.get().status()).isEqualTo(ExecutorCommands.LEDGER_UNAVAILABLE);
        assertThat(lab.cluster.deletionsSent()).isZero();
        assertThat(lab.history(operation)).containsExactly("CLAIMED");
    }

    @Test
    @DisplayName("The local halt stops new work, also between the read and the deletion, and still lets outcomes be settled and reported")
    void localHalt() throws Exception {
        RoleBindingDeletion operation = present();
        Files.createFile(lab.haltFile);
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.HALTED.status());
        assertThat(lab.authority.tokens).isEmpty();
        Files.delete(lab.haltFile);

        lab.set("kubernetes.timeout", "PT10S");
        lab.set("executor.quiet-period", "PT10S");
        var hold = lab.cluster.holdAt("GET " + FakeCluster.BINDINGS, false);
        var run = CompletableFuture.supplyAsync(this::executeUnchecked);
        hold.await();
        Files.createFile(lab.haltFile);
        hold.release();
        run.get();
        assertThat(lab.cluster.deletionsSent()).isZero();
        ended(operation, "CLAIMED APPLYING NOT_APPLIED", AttemptOutcome.NOT_APPLIED);

        // A halt file that cannot be looked for counts as a halt.
        Files.delete(lab.haltFile);
        lab.set("executor.halt-file", "/nonexistent-directory/halt");
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.HALTED.status());
        lab.set("executor.halt-file", lab.directory.resolve("h".repeat(300)).toString()); // Longer than a file name may be.
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.HALTED.status());
    }

    @Test
    @DisplayName("The executor's own limit of attempts holds although the authority would allow more")
    void attemptLimit() throws Exception {
        RoleBindingDeletion operation = present();
        lab.set("executor.max-attempts", "2");
        lab.cluster.overrides.put("DELETE ", new LocalHttps.Reply(403, FakeCluster.status("Failure", "Forbidden", operation.name(), null)));
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.execute().output()).contains("MANUAL_REVIEW");
        assertThat(lab.authority.attempts(operation)).hasSize(2);
        assertThat(lab.cluster.deletionsSent()).isEqualTo(2);
    }

    @Test
    @DisplayName("A person can take over an attempt that nothing can settle; the others then continue, and it is never attempted again")
    void abandon() throws Exception {
        RoleBindingDeletion operation = present();
        assertThat(lab.abandon(operation.operationId()).status()).isOne();
        lab.cluster.overrides.put("GET " + FakeCluster.BINDINGS, new LocalHttps.Reply(403, "{}"));
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        assertThat(lab.abandon(operation.operationId()).status()).isZero();
        lab.cluster.overrides.clear();
        RoleBindingDeletion next = present();
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deleted).containsExactly(next.uid());
        ended(operation, "CLAIMED UNKNOWN ABANDONED", AttemptOutcome.UNKNOWN);
        // One that has ended stays as it is.
        Run refused = lab.abandon(next.operationId());
        assertThat(refused.status()).isOne();
        assertThat(refused.output()).contains("only an operation in state UNKNOWN");
    }

    @Test
    @DisplayName("A report the authority refuses is shown, repeated and does not repeat the deletion")
    void refusedReport() throws Exception {
        RoleBindingDeletion operation = present();
        lab.authority.refuseReports = "outcome_final";
        Run first = lab.execute();
        assertThat(first.output()).contains("report of APPLIED refused: outcome_final");
        assertThat(first.status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        lab.authority.listNothing = true;
        assertThat(lab.execute().status()).as("nothing to do, but a report refused").isEqualTo(Executor.Result.AUTHORITY.status());
        lab.authority.listNothing = false;
        lab.authority.refuseReports = null;
        lab.authority.reportStatus = 202;
        assertThat(lab.execute().status()).as("only 204 acknowledges a report").isEqualTo(Executor.Result.AUTHORITY.status());
        lab.authority.reportStatus = 204;
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deletionsSent()).isOne();
        ended(operation, "CLAIMED APPLYING APPLIED", AttemptOutcome.APPLIED);
    }

    @Test
    @DisplayName("An UNKNOWN attempt that the ledger has lost is not explained away")
    void lostLedger() throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.loseAnswer = true;
        lab.execute();
        lab.database.clear();
        Run run = lab.execute();
        assertThat(run.status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(run.output()).contains("is missing from the ledger");
        assertThat(lab.authority.reports(operation)).containsExactly(List.of(AttemptOutcome.UNKNOWN));
    }

    /** A grant that has ended without an outcome, and a ledger that does not know it. */
    private void endedAndForgotten() throws Exception {
        lab.authority.refuseReports = "invalid"; // The run ends before the authority learns the outcome.
        lab.execute();
        lab.authority.refuseReports = null;
        lab.database.clear();
        lab.authority.endGrants();
    }

    @Test
    @DisplayName("K12: a lost ledger and an ended grant: the binding that this executor deleted is not reported as never touched")
    void lostLedgerAfterDeletion() throws Exception {
        RoleBindingDeletion operation = present();
        endedAndForgotten();
        assertThat(lab.cluster.deleted).containsExactly(operation.uid());
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.authority.reports(operation)).containsExactly(List.of(AttemptOutcome.FOUND_ABSENT));
    }

    @Test
    @DisplayName("K12: with the binding still there, NOT_APPLIED only after the quiet period; a deletion that arrives meanwhile is seen")
    void lostLedgerBeforeDeletion() throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.overrides.put("DELETE ", new LocalHttps.Reply(500, ""));
        endedAndForgotten();
        // The deletion of that attempt is still on its way.
        var late = CompletableFuture.runAsync(() -> lab.cluster.remove(operation),
                CompletableFuture.delayedExecutor(1, java.util.concurrent.TimeUnit.SECONDS));
        assertThat(lab.execute().status()).isZero();
        late.get();
        assertThat(lab.authority.reports(operation)).containsExactly(List.of(AttemptOutcome.FOUND_ABSENT));

        RoleBindingDeletion untouched = present();
        endedAndForgotten();
        lab.cluster.overrides.clear();
        long start = System.nanoTime();
        assertThat(lab.execute().status()).isZero();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(Duration.ofSeconds(2));
        assertThat(lab.authority.reports(untouched)).containsExactly(List.of(AttemptOutcome.NOT_APPLIED));
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.cluster.deleted).containsExactly(untouched.uid());
    }

    @Test
    @DisplayName("K12: if the target cannot be read or is not covered, the lost attempt stays open and nothing is reported")
    void lostLedgerUnreadable() throws Exception {
        RoleBindingDeletion operation = present();
        endedAndForgotten();
        lab.cluster.overrides.put("GET ", new LocalHttps.Reply(503, ""));
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        lab.cluster.overrides.clear();
        lab.set("kubernetes.namespaces", "orders");
        int before = lab.cluster.requests.size();
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.cluster.requests).hasSize(before);
        assertThat(lab.authority.reports(operation)).containsExactly(List.of());
    }

    @Test
    @DisplayName("K12: a lost attempt and a new binding of that name: the approved one is gone; another cluster says nothing")
    void lostLedgerRecreated() throws Exception {
        RoleBindingDeletion operation = present();
        endedAndForgotten();
        lab.cluster.put(operation, Map.of("uid", "new-uid"));
        lab.cluster.uid = UUID.randomUUID().toString();
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.authority.reports(operation)).containsExactly(List.of());
        lab.cluster.uid = FakeCluster.UID;
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.authority.reports(operation)).containsExactly(List.of(AttemptOutcome.FOUND_ABSENT));
        assertThat(lab.cluster.has(operation)).isTrue();
    }

    @Test
    @DisplayName("K12: the same while the grant is still valid: the new binding is left alone, and the old one is not reported as untouched")
    void lostLedgerRecreatedWithValidGrant() throws Exception {
        RoleBindingDeletion operation = present();
        lab.authority.refuseReports = "invalid"; // The run ends before the authority learns the outcome.
        lab.execute();
        lab.authority.refuseReports = null;
        assertThat(lab.cluster.deleted).containsExactly(operation.uid());
        lab.database.clear();
        lab.cluster.put(operation, Map.of("uid", "new-uid"));
        assertThat(lab.execute().status()).isZero();
        ended(operation, "CLAIMED FOUND_ABSENT", AttemptOutcome.FOUND_ABSENT);
        assertThat(lab.cluster.has(operation)).isTrue();
        assertThat(lab.cluster.deletionsSent()).isOne();
    }

    @Test
    @DisplayName("K12: a target that stops answering during the quiet period leaves the lost attempt open")
    void lostLedgerUnreadableLater() throws Exception {
        RoleBindingDeletion operation = present();
        lab.cluster.overrides.put("DELETE ", new LocalHttps.Reply(500, ""));
        endedAndForgotten();
        CompletableFuture.runAsync(() -> {
            synchronized (lab.cluster) {
                lab.cluster.overrides.put("GET ", new LocalHttps.Reply(503, ""));
            }
        }, CompletableFuture.delayedExecutor(1, java.util.concurrent.TimeUnit.SECONDS));
        Run run = lab.execute();
        assertThat(run.output()).contains("observing again after the quiet period");
        assertThat(run.status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.authority.reports(operation)).containsExactly(List.of());
    }

    @Test
    @DisplayName("K12: a lost attempt is not settled by looking at the target of another operation")
    void lostLedgerOtherDocument() throws Exception {
        RoleBindingDeletion operation = present();
        endedAndForgotten();
        lab.authority.listedDocument = operation("payments", "elsewhere", "view", "payments", "deployer", FakeCluster.UID);
        int before = lab.cluster.requests.size();
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.cluster.requests).hasSize(before);
        assertThat(lab.authority.reports(operation)).containsExactly(List.of());
    }

    @Test
    @DisplayName("Gate 7: a list of work with an error status, and a reason that is not a code, are not answers")
    void malformedAuthority() throws Exception {
        RoleBindingDeletion operation = present();
        lab.authority.workStatus = 500;
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.authority.attempts(operation)).isEmpty();
        lab.authority.workStatus = 200;
        lab.authority.refuseGrants = "not a code";
        Run run = lab.execute();
        assertThat(run.status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(run.output()).contains("status-409").doesNotContain("not a code");
        lab.authority.refuseGrants = null;
        lab.authority.openMissing = true;
        assertThat(lab.execute().status()).as("work that does not say whether an attempt is open").isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.authority.attempts(operation)).isEmpty();
        assertThat(lab.cluster.requests).isEmpty();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"wrong_state", "not_covered", "self_approval", "digest_mismatch", "grant_ended"})
    @DisplayName("K12: a lost attempt that was revoked, or is refused for any other final reason, is settled by observing")
    void lostLedgerRevoked(String reason) throws Exception {
        RoleBindingDeletion operation = present();
        lab.authority.refuseReports = "invalid"; // The run ends before the authority learns the outcome.
        lab.execute();
        lab.authority.refuseReports = null;
        lab.database.clear();
        lab.authority.grantRequests = 0;
        lab.authority.refuseGrants = reason;
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.authority.reports(operation)).containsExactly(List.of(AttemptOutcome.FOUND_ABSENT));
    }

    @Test
    @DisplayName("Revoked after the grant was issued and before it was recorded: NOT_APPLIED, only after the quiet period")
    void revokedBeforeRecording() throws Exception {
        RoleBindingDeletion operation = present();
        lab.authority.issue(operation);
        lab.authority.refuseGrants = "wrong_state";
        long start = System.nanoTime();
        assertThat(lab.execute().status()).isZero();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(Duration.ofSeconds(2));
        assertThat(lab.authority.reports(operation)).containsExactly(List.of(AttemptOutcome.NOT_APPLIED));
        assertThat(lab.cluster.deletionsSent()).isZero();
    }

    @Test
    @DisplayName("The authority's halt says nothing about a lost attempt: it stays open until the halt ends")
    void lostLedgerHalted() throws Exception {
        RoleBindingDeletion operation = present();
        endedAndForgotten();
        lab.authority.halted = true;
        lab.execute();
        assertThat(lab.authority.reports(operation)).containsExactly(List.of());
        lab.authority.halted = false;
        assertThat(lab.execute().status()).isZero();
        assertThat(lab.authority.reports(operation)).containsExactly(List.of(AttemptOutcome.FOUND_ABSENT));
    }

    // --- The authority is asked again just before the deletion --------------------------------------

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"wrong_state", "halted", "not a code"})
    @DisplayName("Gate 1: a grant that the authority does not confirm after the target was read is not used")
    void notConfirmed(String reason) throws Exception {
        RoleBindingDeletion operation = present();
        lab.authority.grantsBeforeRefusal = 1;
        lab.authority.refuseGrants = reason;
        assertThat(lab.execute().output()).contains("grant not confirmed: ");
        assertThat(lab.authority.grantRequests).isEqualTo(2);
        assertThat(lab.cluster.deletionsSent()).isZero();
        ended(operation, "CLAIMED APPLYING NOT_APPLIED", AttemptOutcome.NOT_APPLIED);
    }

    @Test
    @DisplayName("Gate 1: an authority that stops answering, or answers with another grant, confirms nothing")
    void confirmationMissing() throws Exception {
        RoleBindingDeletion operation = present();
        lab.set("kubernetes.timeout", "PT10S");
        lab.set("executor.quiet-period", "PT10S");
        var hold = lab.cluster.holdAt("GET " + FakeCluster.BINDINGS, false);
        var run = CompletableFuture.supplyAsync(this::executeUnchecked);
        hold.await();
        lab.authority.down = true;
        hold.release();
        assertThat(run.get().output()).contains("grant not confirmed: status-503");
        assertThat(run.get().status()).isEqualTo(Executor.Result.AUTHORITY.status());
        assertThat(lab.history(operation)).containsExactly("CLAIMED APPLYING NOT_APPLIED");
        lab.authority.down = false;
        lab.authority.tamper = answer -> lab.authority.grantRequests < 2 ? answer
                : Map.of("grant", answer.get("grant") + "A", "document", answer.get("document"));
        lab.authority.grantRequests = 0;
        assertThat(lab.execute().output()).contains("grant not confirmed: another grant");
        assertThat(lab.cluster.deletionsSent()).isZero();
    }

    @Test
    @DisplayName("K12: a grant issued to an earlier run: that the binding is still there proves nothing before the quiet period")
    void issuedBeforeAndUnchanged() throws Exception {
        RoleBindingDeletion unconfirmed = present();
        lab.authority.issue(unconfirmed);
        lab.authority.grantsBeforeRefusal = 1;
        lab.authority.refuseGrants = "wrong_state";
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        ended(unconfirmed, "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
    }

    @Test
    @DisplayName("K12: the same if the cluster refuses the deletion, or a finalizer holds the binding")
    void issuedBeforeAndRefused() throws Exception {
        RoleBindingDeletion refused = present();
        lab.authority.issue(refused);
        lab.cluster.overrides.put("DELETE ", new LocalHttps.Reply(403, FakeCluster.status("Failure", "Forbidden", refused.name(), null)));
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        ended(refused, "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
    }

    @Test
    @DisplayName("K12: the same if the approved binding was replaced in the meantime: it is gone, not changed by others")
    void issuedBeforeAndReplaced() throws Exception {
        RoleBindingDeletion operation = present();
        lab.authority.issue(operation);
        lab.set("kubernetes.timeout", "PT10S");
        lab.set("executor.quiet-period", "PT10S");
        var hold = lab.cluster.holdAt("DELETE " + FakeCluster.BINDINGS, false);
        var run = CompletableFuture.supplyAsync(this::executeUnchecked);
        hold.await();
        lab.cluster.put(operation, Map.of("uid", "new-uid"));
        hold.release();
        assertThat(run.get().status()).isZero();
        ended(operation, "CLAIMED APPLYING FOUND_ABSENT", AttemptOutcome.FOUND_ABSENT);
        assertThat(lab.cluster.has(operation)).isTrue();
    }

    @Test
    @DisplayName("A refusal of a grant that was never issued is no attempt: nothing is observed or reported")
    void neverIssued() throws Exception {
        present();
        lab.authority.refuseGrants = "attempts_exhausted";
        Run run = lab.execute();
        assertThat(run.status()).isZero();
        assertThat(run.output()).contains("no grant: attempts_exhausted");
        assertThat(lab.cluster.requests).isEmpty();
    }

    @Test
    @DisplayName("K12: a finalizer on the binding of a grant issued to an earlier run is not reported as refused")
    void issuedBeforeAndHeld() throws Exception {
        RoleBindingDeletion held = approved();
        lab.cluster.put(held, Map.of("finalizers", List.of("example.com/hold")));
        lab.authority.issue(held);
        assertThat(lab.execute().status()).isEqualTo(Executor.Result.UNSETTLED.status());
        ended(held, "CLAIMED UNKNOWN", AttemptOutcome.UNKNOWN);
    }

    // --- Gate 8: secrets --------------------------------------------------------------------------

    @Test
    @DisplayName("Gate 8: no token, grant, key or password in the output or in the database")
    void secrets() throws Exception {
        present();
        lab.execute();
        RoleBindingDeletion lost = present();
        lab.cluster.loseAnswer = true;
        lab.execute();
        lab.execute();
        assertThat(lab.history(lost)).hasSize(1);
        String database = lab.database.superuser("SELECT string_agg(t::text, ' ') FROM (SELECT o::text AS t FROM executor.operation o"
                + " UNION ALL SELECT a::text FROM executor.attempt a UNION ALL SELECT h::text FROM executor.attempt_history h) x");
        assertThat(database).contains(lost.operationId().toString());
        List<String> secrets = new java.util.ArrayList<>(lab.authority.tokens);
        for (String token : lab.authority.tokens) {
            secrets.addAll(List.of(token.split("\\.")));
        }
        for (String name : List.of(ExecutorConfiguration.KEYSTORE_PASSWORD, ExecutorConfiguration.TRUSTSTORE_PASSWORD,
                ExecutorConfiguration.KUBERNETES_TOKEN, ExecutorConfiguration.LEDGER_PASSWORD)) {
            secrets.add(Files.readString(lab.directory.resolve(name)));
        }
        assertThat(lab.log.toString()).isNotEmpty().doesNotContain(secrets);
        assertThat(database).doesNotContain(secrets);
    }

    @Test
    @DisplayName("A wrong configuration stops the executor before it contacts anyone")
    void configuration() throws Exception {
        present();
        Path ca = Path.of(lab.configuration.getProperty("kubernetes.ca-file"));
        List<Map.Entry<String, String>> wrong = List.of(Map.entry("executor.quiet-period", "PT1S"),
                Map.entry("executor.max-attempts", "11"), Map.entry("executor.max-attempts", "0"),
                Map.entry("kubernetes.namespaces", "payments,kube-system"), Map.entry("kubernetes.namespaces", "payments,*"),
                Map.entry("kubernetes.protected-namespaces", "identity,*"), Map.entry("kubernetes.protected-namespaces", "Platform"),
                Map.entry("kubernetes.protected-namespaces", ""), Map.entry("kubernetes.api-server", "http://127.0.0.1:1"),
                Map.entry("authority.endpoint", "https://user@127.0.0.1:1"), Map.entry("authority.key." + FakeAuthority.KEY_ID, ca.toString()),
                Map.entry("kubernetes.timeout", "PT0S"), Map.entry("executor.identity", "executor"));
        for (var entry : wrong) {
            Object before = lab.configuration.setProperty(entry.getKey(), entry.getValue());
            assertThat(lab.execute().status()).as("%s", entry).isEqualTo(ExecutorCommands.CONFIGURATION_ERROR);
            if (before == null) {
                lab.configuration.remove(entry.getKey());
            } else {
                lab.configuration.put(entry.getKey(), before);
            }
        }
        assertThat(lab.authority.tokens).isEmpty();
        assertThat(lab.execute().status()).isZero();
    }

    @ParameterizedTest
    @ValueSource(strings = {"kubernetes.protected-namespace", "kubernetes.protectedNamespaces", "kubernetes.Protected-namespaces", "protected-namespaces",
        "executor.protected-namespaces", "authority.keys.grant-1", "kubernetes.protected-namespaces."})
    @DisplayName("A property that nobody reads stops the executor: ignored, it would protect nothing")
    void unknownProperty(String name) throws Exception {
        RoleBindingDeletion operation = approved(operation("payments", "monitoring", "view", "platform", "reader", FakeCluster.UID));
        lab.cluster.put(operation);
        lab.set(name, "platform");
        var run = lab.execute();
        assertThat(run.status()).isEqualTo(ExecutorCommands.CONFIGURATION_ERROR);
        assertThat(lab.log.toString()).contains("unknown configuration property " + name).doesNotContain("platform");
        assertThat(lab.authority.tokens).isEmpty();
        assertThat(lab.cluster.requests).isEmpty();
    }

    @Test
    @DisplayName("A property written twice stops the executor: only the last one would count")
    void propertyWrittenTwice() throws Exception {
        Map<String, String> environment = lab.environment();
        Path file = Path.of(environment.get("IDENTIVYR_EXECUTOR_CONFIG"));
        String once = Files.readString(file) + "kubernetes.protected-namespaces=platform\n";
        Files.writeString(file, once);
        assertThat(ExecutorConfiguration.load(environment)).isNotNull();
        for (String again : List.of("kubernetes.protected-namespaces=vault\n", "kubernetes.protected-namespaces : vault\n", "kubernetes.protected\\u002dnamespaces=vault\n")) {
            Files.writeString(file, once + again);
            assertThatIllegalArgumentException().isThrownBy(() -> ExecutorConfiguration.load(environment))
                    .withMessage("configuration property kubernetes.protected-namespaces is written twice");
        }
    }

    @Test
    @DisplayName("Protected namespaces in a variable stop the executor, which reads them in its file; the authority's variable does not")
    void protectionInAVariable() throws Exception {
        Map<String, String> environment = lab.environment();
        environment.put("IDENTIVYR_AUTHORITY_PROTECTED_NAMESPACES", "platform");
        assertThat(ExecutorConfiguration.load(environment)).isNotNull();
        for (String name : List.of("IDENTIVYR_EXECUTOR_PROTECTED_NAMESPACES", "IDENTIVYR_PROTECTED_NAMESPACES")) {
            environment.put(name, "platform");
            assertThatIllegalArgumentException().isThrownBy(() -> ExecutorConfiguration.load(environment)).withMessageStartingWith("unknown variable " + name);
            environment.remove(name);
        }
    }

    @Test
    @DisplayName("Every property that the guide names is accepted")
    void documentedProperties() throws Exception {
        for (var entry : Map.of("kubernetes.protected-namespaces", "platform, vault", "kubernetes.timeout", "PT5S", "authority.timeout", "PT5S",
                "executor.quiet-period", "PT75S", "executor.max-attempts", "3").entrySet()) {
            lab.set(entry.getKey(), entry.getValue());
        }
        assertThat(lab.execute().status()).isZero();
    }
}
