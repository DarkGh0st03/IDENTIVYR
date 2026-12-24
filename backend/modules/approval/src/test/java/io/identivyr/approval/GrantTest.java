package io.identivyr.approval;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.approval.GrantRejectedException.Reason;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class GrantTest {

    private static final GrantSigner SIGNER = new GrantSigner("grant-1", Fixtures.KEY.getPrivate());
    private static final RoleBindingDeletion OPERATION = Fixtures.operation();

    @Test
    @DisplayName("RFC 8037, appendix A.4: the JWS signature primitive gives the published signature")
    void rfc8037() throws Exception {
        byte[] input = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc".getBytes(StandardCharsets.US_ASCII);
        String published = "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";

        assertThat(GrantSigner.encode(GrantSigner.sign(Fixtures.KEY.getPrivate(), input))).isEqualTo(published);
        assertThat(GrantVerifier.verify(Fixtures.KEY.getPublic(), input, Base64.getUrlDecoder().decode(published))).isTrue();
    }

    @Test
    @DisplayName("SR-019: the signed grant equals that of an independent implementation, and is accepted")
    void knownAnswer() throws Exception {
        assertThat(SIGNER.sign(Fixtures.grant())).isEqualTo(Fixtures.GRANT);
        assertThat(verifier(Fixtures.ISSUED).verify(Fixtures.GRANT, OPERATION)).isEqualTo(Fixtures.grant());
    }

    @Test
    @DisplayName("ST08: a grant is valid from its issue until its end, both less the tolerated clock difference")
    void validity() throws Exception {
        assertThat(verifier(Fixtures.ISSUED.minusSeconds(5)).verify(Fixtures.GRANT, OPERATION)).isNotNull();
        assertThat(reason(Fixtures.ISSUED.minusSeconds(5).minusNanos(1), Fixtures.GRANT, OPERATION)).isEqualTo(Reason.NOT_YET_VALID);
        assertThat(verifier(Fixtures.ISSUED.plusSeconds(55).minusNanos(1)).verify(Fixtures.GRANT, OPERATION)).isNotNull();
        assertThat(reason(Fixtures.ISSUED.plusSeconds(55), Fixtures.GRANT, OPERATION)).isEqualTo(Reason.EXPIRED);
    }

    @Test
    @DisplayName("ST08: a clock late by the tolerated difference, whatever it is, never uses a grant for more than its 60 seconds")
    void lateClock() throws Exception {
        for (int late = 0; late <= GrantVerifier.MAX_CLOCK_SKEW.toSeconds(); late++) {
            Duration difference = Duration.ofSeconds(late);
            for (int age = 0; age <= 60 + late; age++) {
                Clock itsClock = Clock.fixed(Fixtures.ISSUED.plusSeconds(age).minus(difference), ZoneOffset.UTC);
                var executor = new GrantVerifier(Fixtures.AUTHORITY, Fixtures.EXECUTOR, Map.of("grant-1", Fixtures.KEY.getPublic()),
                        itsClock, difference);
                if (age < 60) {
                    assertThat(executor.verify(Fixtures.GRANT, OPERATION)).isNotNull();
                } else {
                    assertThat(catchThrowableOfType(GrantRejectedException.class, () -> executor.verify(Fixtures.GRANT, OPERATION)).reason())
                            .as("late %d s, age %d s", late, age).isEqualTo(Reason.EXPIRED);
                }
            }
        }
    }

    @Test
    @DisplayName("An operation past its own end is refused even with a valid grant")
    void operationExpired() {
        RoleBindingDeletion ending = Fixtures.operation("payments", "x", Fixtures.ISSUED.plusSeconds(10));
        String grant = SIGNER.sign(Fixtures.grant(Fixtures.AUTHORITY, Fixtures.EXECUTOR, ending.digest(), Fixtures.ISSUED,
                Fixtures.ISSUED.plusSeconds(60)));

        assertThat(reason(Fixtures.ISSUED.plusSeconds(5).minusNanos(1), grant, ending)).isNull();
        assertThat(reason(Fixtures.ISSUED.plusSeconds(5), grant, ending)).isEqualTo(Reason.OPERATION_EXPIRED);
    }

    @Test
    @DisplayName("ST06: an operation changed after approval is refused")
    void changedOperation() {
        RoleBindingDeletion other = Fixtures.operation("payments", "another", OPERATION.expiresAt());

        assertThat(reason(Fixtures.ISSUED, Fixtures.GRANT, other)).isEqualTo(Reason.OPERATION_MISMATCH);
    }

    @Test
    @DisplayName("A grant whose claims disagree with the digest's own operation is refused")
    void inconsistentClaims() {
        ExecutionGrant g = Fixtures.grant();
        ExecutionGrant otherOperation = new ExecutionGrant(g.grantId(), g.issuer(), g.executor(), UUID.randomUUID(),
                g.operationDigest(), g.requester(), g.approver(), 1, g.issuedAt(), g.expiresAt());
        ExecutionGrant otherRequester = new ExecutionGrant(g.grantId(), g.issuer(), g.executor(), g.operationId(),
                g.operationDigest(), "someone-else", g.approver(), 1, g.issuedAt(), g.expiresAt());

        assertThat(reason(Fixtures.ISSUED, SIGNER.sign(otherOperation), OPERATION)).isEqualTo(Reason.OPERATION_MISMATCH);
        assertThat(reason(Fixtures.ISSUED, SIGNER.sign(otherRequester), OPERATION)).isEqualTo(Reason.OPERATION_MISMATCH);
    }

    @Test
    @DisplayName("A grant for another executor, or from another issuer, is refused")
    void audienceAndIssuer() {
        String other = "spiffe://identivyr.lab/executor/other";
        Instant end = Fixtures.ISSUED.plusSeconds(60);
        String forOther = SIGNER.sign(Fixtures.grant(Fixtures.AUTHORITY, other, Fixtures.DIGEST, Fixtures.ISSUED, end));
        String fromOther = SIGNER.sign(Fixtures.grant(other, Fixtures.EXECUTOR, Fixtures.DIGEST, Fixtures.ISSUED, end));

        assertThat(reason(Fixtures.ISSUED, forOther, OPERATION)).isEqualTo(Reason.WRONG_EXECUTOR);
        assertThat(reason(Fixtures.ISSUED, fromOther, OPERATION)).isEqualTo(Reason.WRONG_ISSUER);
        // The operation names the first executor; the other one may not use even a grant addressed to itself.
        var otherVerifier = new GrantVerifier(Fixtures.AUTHORITY, other, Map.of("grant-1", Fixtures.KEY.getPublic()),
                Clock.fixed(Fixtures.ISSUED, ZoneOffset.UTC), Duration.ZERO);
        assertThat(catchThrowableOfType(GrantRejectedException.class, () -> otherVerifier.verify(forOther, OPERATION)).reason())
                .isEqualTo(Reason.WRONG_EXECUTOR);
    }

    @Test
    @DisplayName("Wrong key, unknown key identifier, and any altered byte are refused")
    void signature() throws Exception {
        PublicKey stranger = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
        var wrongKey = new GrantVerifier(Fixtures.AUTHORITY, Fixtures.EXECUTOR, Map.of("grant-1", stranger),
                Clock.fixed(Fixtures.ISSUED, ZoneOffset.UTC), Duration.ZERO);
        assertThat(catchThrowableOfType(GrantRejectedException.class, () -> wrongKey.verify(Fixtures.GRANT, OPERATION)).reason())
                .isEqualTo(Reason.BAD_SIGNATURE);
        String otherId = new GrantSigner("grant-2", Fixtures.KEY.getPrivate()).sign(Fixtures.grant());
        assertThat(reason(Fixtures.ISSUED, otherId, OPERATION)).isEqualTo(Reason.UNKNOWN_KEY);

        for (int i = 0; i < Fixtures.GRANT.length(); i++) {
            char c = Fixtures.GRANT.charAt(i);
            String altered = Fixtures.GRANT.substring(0, i) + (c == 'A' ? 'B' : 'A') + Fixtures.GRANT.substring(i + 1);
            assertThat(reason(Fixtures.ISSUED, altered, OPERATION)).as("position %d", i)
                    .isIn(Reason.MALFORMED, Reason.UNKNOWN_KEY, Reason.BAD_SIGNATURE);
        }
    }

    @Test
    @DisplayName("The token never chooses the algorithm; other forms of a JWS are refused, even correctly signed")
    void header() throws Exception {
        for (String header : new String[] {
            "{\"alg\":\"none\",\"kid\":\"grant-1\",\"typ\":\"identivyr-grant+jwt\"}",
            "{\"alg\":\"EdDSA\",\"kid\":\"grant-1\",\"typ\":\"identivyr-grant+jwt\"}",
            "{\"alg\":\"HS256\",\"kid\":\"grant-1\",\"typ\":\"identivyr-grant+jwt\"}",
            "{\"alg\":\"Ed25519\",\"kid\":\"grant-1\",\"typ\":\"JWT\"}",
            "{\"alg\":\"Ed25519\",\"typ\":\"identivyr-grant+jwt\"}",
            "{\"alg\":\"Ed25519\",\"crit\":\"b64\",\"kid\":\"grant-1\",\"typ\":\"identivyr-grant+jwt\"}",
            "{\"kid\":\"grant-1\",\"alg\":\"Ed25519\",\"typ\":\"identivyr-grant+jwt\"}"}) {
            assertThat(reason(Fixtures.ISSUED, signed(header, new String(Fixtures.grant().claims(), StandardCharsets.UTF_8)), OPERATION))
                    .as(header).isEqualTo(Reason.MALFORMED);
        }
        String[] parts = Fixtures.GRANT.split("\\.");
        for (String token : new String[] {null, "", "..", parts[0] + "." + parts[1], parts[0] + "." + parts[1] + ".",
            Fixtures.GRANT + ".", Fixtures.GRANT + "==", " " + Fixtures.GRANT, "x".repeat(5000)}) {
            assertThat(reason(Fixtures.ISSUED, token, OPERATION)).as(token)
                    .isIn(Reason.MALFORMED, Reason.BAD_SIGNATURE).isNotNull();
        }
    }

    @Test
    @DisplayName("Correctly signed claims that no grant may have are refused: long life, self-approval, extra or missing claims")
    void claims() throws Exception {
        String header = new String(GrantSigner.header("grant-1"), StandardCharsets.UTF_8);
        String claims = new String(Fixtures.grant().claims(), StandardCharsets.UTF_8);
        assertThat(reason(Fixtures.ISSUED, signed(header, claims), OPERATION)).isNull();

        for (String altered : new String[] {
            claims.replace("1798020660", "1798020661"),
            claims.replace("1798020660", "1798020600"),
            claims.replace(Fixtures.APPROVER, OPERATION.requester()),
            claims.replace("\"attempt\":1,", ""),
            claims.replace("\"attempt\":1,", "\"attempt\":0,"),
            claims.replace("\"attempt\":1,", "\"attempt\":11,"),
            claims.replace("\"attempt\":1,", "\"attempt\":4294967297,"),
            claims.replace("{\"approver\"", "{\"any\":\"x\",\"approver\""),
            claims.replace(Fixtures.APPROVER, "a b"),
            claims.replace(OPERATION.requester(), "-"),
            claims.replace(Fixtures.DIGEST, Fixtures.DIGEST.substring(1)),
            claims.replace(Fixtures.DIGEST, Fixtures.DIGEST + "0"),
            claims.replace(Fixtures.AUTHORITY, "https://identivyr.lab/approval-authority"),
            claims.replace(Fixtures.EXECUTOR, "https://identivyr.lab/executor")}) {
            assertThat(altered).isNotEqualTo(claims);
            assertThat(reason(Fixtures.ISSUED, signed(header, altered), OPERATION)).as(altered).isEqualTo(Reason.MALFORMED);
        }
    }

    @Test
    @DisplayName("Grants are made only in whole seconds, and up to the last allowed attempt")
    void grantLimits() {
        Instant t = Fixtures.ISSUED;
        assertThatIllegalArgumentException().isThrownBy(() ->
                Fixtures.grant(Fixtures.AUTHORITY, Fixtures.EXECUTOR, Fixtures.DIGEST, t.plusMillis(1), t.plusSeconds(60)));
        assertThatIllegalArgumentException().isThrownBy(() ->
                Fixtures.grant(Fixtures.AUTHORITY, Fixtures.EXECUTOR, Fixtures.DIGEST, t, t.plusMillis(1500)));
        ExecutionGrant g = Fixtures.grant();
        assertThat(new ExecutionGrant(g.grantId(), g.issuer(), g.executor(), g.operationId(), g.operationDigest(), g.requester(),
                g.approver(), 10, g.issuedAt(), g.expiresAt()).attempt()).isEqualTo(10);
    }

    @Test
    void onlyEd25519Keys() throws Exception {
        var ed448 = KeyPairGenerator.getInstance("Ed448").generateKeyPair();
        var ec = KeyPairGenerator.getInstance("EC").generateKeyPair();
        Clock clock = Clock.systemUTC();

        assertThatIllegalArgumentException().isThrownBy(() -> new GrantSigner("k", ed448.getPrivate()));
        assertThatIllegalArgumentException().isThrownBy(() -> new GrantSigner("k", ec.getPrivate()));
        assertThat(new GrantSigner("k".repeat(64), Fixtures.KEY.getPrivate()).keyId()).hasSize(64);
        assertThatIllegalArgumentException().isThrownBy(() -> new GrantSigner("k".repeat(65), Fixtures.KEY.getPrivate()));
        for (Map<String, PublicKey> keys : java.util.List.<Map<String, PublicKey>>of(Map.of(), Map.of("k", ed448.getPublic()),
                Map.of("k", ec.getPublic()), Map.of("K 1", Fixtures.KEY.getPublic()))) {
            assertThatIllegalArgumentException().isThrownBy(() ->
                    new GrantVerifier(Fixtures.AUTHORITY, Fixtures.EXECUTOR, keys, clock, Duration.ZERO));
        }
        Map<String, PublicKey> good = Map.of("k", Fixtures.KEY.getPublic());
        assertThatIllegalArgumentException().isThrownBy(() ->
                new GrantVerifier(Fixtures.AUTHORITY, Fixtures.EXECUTOR, good, clock, Duration.ofSeconds(11)));
        assertThatIllegalArgumentException().isThrownBy(() ->
                new GrantVerifier(Fixtures.AUTHORITY, Fixtures.EXECUTOR, good, clock, Duration.ofSeconds(-1)));
        assertThat(new GrantVerifier(Fixtures.AUTHORITY, Fixtures.EXECUTOR, good, clock, Duration.ofSeconds(10))).isNotNull();
    }

    @Test
    @DisplayName("An outcome that concludes ends the operation; only UNKNOWN can be replaced, and not by itself")
    void outcomes() {
        for (AttemptOutcome outcome : AttemptOutcome.values()) {
            assertThat(outcome.concludes()).isEqualTo(outcome != AttemptOutcome.NOT_APPLIED && outcome != AttemptOutcome.UNKNOWN);
            for (AttemptOutcome previous : AttemptOutcome.values()) {
                assertThat(outcome.mayReplace(previous)).isEqualTo(previous == AttemptOutcome.UNKNOWN && outcome != AttemptOutcome.UNKNOWN);
            }
        }
    }

    private static String signed(String header, String claims) throws Exception {
        String input = GrantSigner.encode(header.getBytes(StandardCharsets.UTF_8)) + "."
                + GrantSigner.encode(claims.getBytes(StandardCharsets.UTF_8));
        return input + "." + GrantSigner.encode(GrantSigner.sign(Fixtures.KEY.getPrivate(), input.getBytes(StandardCharsets.US_ASCII)));
    }

    private static GrantVerifier verifier(Instant now) {
        return new GrantVerifier(Fixtures.AUTHORITY, Fixtures.EXECUTOR, Map.of("grant-1", Fixtures.KEY.getPublic()),
                Clock.fixed(now, ZoneOffset.UTC), Duration.ofSeconds(5));
    }

    /** Why the grant is refused, or null if it is accepted. */
    private static Reason reason(Instant now, String token, RoleBindingDeletion operation) {
        try {
            verifier(now).verify(token, operation);
            return null;
        } catch (GrantRejectedException e) {
            return e.reason();
        }
    }
}
