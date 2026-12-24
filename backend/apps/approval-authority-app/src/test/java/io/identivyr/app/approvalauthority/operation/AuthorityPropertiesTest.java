package io.identivyr.app.approvalauthority.operation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import io.identivyr.app.approvalauthority.operation.AuthorityProperties.ExecutionTarget;
import io.identivyr.app.approvalauthority.support.Authority;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The authority does not start with a configuration or a key that is not safe. */
class AuthorityPropertiesTest {

    private static final Path KEY = Path.of("key.pem");
    private static final ExecutionTarget TARGET = new ExecutionTarget("lab", "uid", Authority.EXECUTOR);

    @Test
    void theDefaultsAreTheDecidedLimits() {
        AuthorityProperties p = new AuthorityProperties(Authority.IDENTITY, "k", KEY, null, null, null, null, null, null, null, null);
        assertThat(p.targets()).isEmpty();
        assertThat(p.protectedNamespaces()).containsExactlyInAnyOrder("kube-system", "kube-public", "kube-node-lease");
        assertThat(p.grantLifetime()).isEqualTo(Duration.ofSeconds(60));
        assertThat(p.approvalValidity()).isEqualTo(Duration.ofHours(1));
        assertThat(p.maxOperationLifetime()).isEqualTo(Duration.ofHours(24));
        assertThat(p.maxAttempts()).isEqualTo(3);
        assertThat(p.maxOpenOperations()).isEqualTo(100);
    }

    @Test
    void configuredNamespacesAddToTheProtectedOnes() {
        assertThat(new AuthorityProperties(Authority.IDENTITY, "k", KEY, null, Set.of("vault"), null, null, null, null, null, null).protectedNamespaces())
                .hasSize(4).contains("vault", "kube-system");
    }

    @ParameterizedTest
    @ValueSource(strings = {"Platform", "platform/", "platform*", "platform;other", "platform other", "\"platform\"", " platform", "", "-platform",
        "platform-", "platform.other", "platform_other", "aaaaaaaaaabbbbbbbbbbccccccccccddddddddddeeeeeeeeeeffffffffffgggg"})
    void aTextThatCannotBeANamespaceStopsTheStart(String text) {
        invalid("protected-namespaces", () -> protecting(Set.of(text)));
        invalid("protected-namespaces", () -> protecting(Set.of("vault", text)));
    }

    @Test
    void anEmptyListStopsTheStart() {
        invalid("protected-namespaces", () -> protecting(Set.of()));
        assertThat(protecting(Set.of("0", "a-b", "aaaaaaaaaabbbbbbbbbbccccccccccddddddddddeeeeeeeeeeffffffffffggg")).protectedNamespaces()).hasSize(6);
    }

    @Test
    void unsafeValuesStopTheStart() {
        invalid("identity", () -> new AuthorityProperties("authority", "k", KEY, null, null, null, null, null, null, null, null));
        invalid("signing-key", () -> new AuthorityProperties(Authority.IDENTITY, " ", KEY, null, null, null, null, null, null, null, null));
        invalid("signing-key", () -> new AuthorityProperties(Authority.IDENTITY, null, KEY, null, null, null, null, null, null, null, null));
        invalid("signing-key", () -> new AuthorityProperties(Authority.IDENTITY, "k", null, null, null, null, null, null, null, null, null));
        invalid("targets", () -> targets(TARGET, TARGET));
        invalid("targets", () -> targets(new ExecutionTarget(" ", "uid", Authority.EXECUTOR)));
        invalid("targets", () -> targets(new ExecutionTarget(null, "uid", Authority.EXECUTOR)));
        invalid("targets", () -> targets(new ExecutionTarget("lab", null, Authority.EXECUTOR)));
        invalid("targets", () -> targets(new ExecutionTarget("lab", "", Authority.EXECUTOR)));
        invalid("targets.executor", () -> targets(new ExecutionTarget("lab", "uid", "executor")));
        invalid("grant-lifetime", () -> limits(null, null, Duration.ofSeconds(61), null, null));
        invalid("grant-lifetime", () -> limits(null, null, Duration.ZERO, null, null));
        invalid("approval-validity", () -> limits(null, Duration.ofHours(25), null, null, null));
        invalid("max-operation-lifetime", () -> limits(Duration.ofDays(8), null, null, null, null));
        invalid("max-attempts", () -> limits(null, null, null, 0, null));
        invalid("max-attempts", () -> limits(null, null, null, 11, null));
        invalid("max-open-operations", () -> limits(null, null, null, null, 1001));
        limits(Duration.ofDays(7), Duration.ofHours(24), Duration.ofSeconds(1), 10, 1000);
        limits(null, null, null, 1, 1);
    }

    @Test
    void oneAccountBelongsToOnePerson() {
        people(Set.of("a"), Set.of("b"));
        invalid("people", () -> people(Set.of()));
        invalid("people", () -> people(Set.of("a", " ")));
        invalid("people", () -> people(Set.of("a", "b ")));
        invalid("people", () -> people(Set.of("a", "b"), Set.of("b", "c")));
    }

    @Test
    void onlyAnAccountOfAnotherDeclaredPersonApproves() {
        AuthorityProperties p = people(Set.of("a", "b"), Set.of("c"));
        assertThat(p.cannotApprove("c", "a")).isEmpty();
        assertThat(p.cannotApprove("b", "c")).isEmpty();
        for (String own : List.of("a", "b")) {
            assertThat(p.cannotApprove("a", own)).contains(Refusal.Reason.SELF_APPROVAL);
        }
        assertThat(p.cannotApprove("x", "x")).contains(Refusal.Reason.SELF_APPROVAL);
        assertThat(p.cannotApprove("x", "a")).as("an approver nobody declared").contains(Refusal.Reason.UNDECLARED_ACCOUNT);
        assertThat(p.cannotApprove("a", "x")).as("a requester nobody declared").contains(Refusal.Reason.UNDECLARED_ACCOUNT);
        assertThat(p.cannotApprove("x", "y")).contains(Refusal.Reason.UNDECLARED_ACCOUNT);
        assertThat(people().cannotApprove("a", "c")).as("nobody is declared").contains(Refusal.Reason.UNDECLARED_ACCOUNT);
        assertThat(limits(null, null, null, null, null).cannotApprove("a", "c")).as("without the setting").contains(Refusal.Reason.UNDECLARED_ACCOUNT);
    }

    @Test
    void theSigningKeyIsAPrivateEd25519File(@TempDir Path directory) throws Exception {
        assertThat(SigningKey.load("k", Authority.keyFile(directory)).keyId()).isEqualTo("k");
        byte[] key = Authority.KEY.getPrivate().getEncoded();
        assertThat(SigningKey.load("k", Authority.keyFile(directory, key, "r--------")).keyId()).isEqualTo("k");
        for (String permissions : List.of("rw-r-----", "rw----r--", "rwx------")) {
            Path file = Authority.keyFile(directory, key, permissions);
            assertThatIllegalStateException().isThrownBy(() -> SigningKey.load("k", file)).withMessageContaining("owner only");
        }
        byte[] ec = KeyPairGenerator.getInstance("EC").generateKeyPair().getPrivate().getEncoded();
        for (byte[] other : List.of(ec, new byte[] {1, 2, 3})) {
            Path file = Authority.keyFile(directory, other, "rw-------");
            assertThatIllegalStateException().isThrownBy(() -> SigningKey.load("k", file)).withMessageContaining("does not hold").withNoCause();
        }
        Path bare = Authority.keyFile(directory);
        Files.writeString(bare, "not a key");
        assertThatIllegalStateException().isThrownBy(() -> SigningKey.load("k", bare));
        assertThatIllegalStateException().isThrownBy(() -> SigningKey.load("k", directory.resolve("missing")));
    }

    @SafeVarargs
    private static AuthorityProperties people(Set<String>... people) {
        return new AuthorityProperties(Authority.IDENTITY, "k", KEY, null, null, null, null, null, null, null, List.of(people));
    }

    private static AuthorityProperties targets(ExecutionTarget... targets) {
        return new AuthorityProperties(Authority.IDENTITY, "k", KEY, List.of(targets), null, null, null, null, null, null, null);
    }

    private static AuthorityProperties protecting(Set<String> namespaces) {
        return new AuthorityProperties(Authority.IDENTITY, "k", KEY, null, namespaces, null, null, null, null, null, null);
    }

    private static AuthorityProperties limits(Duration lifetime, Duration approval, Duration grant, Integer attempts, Integer open) {
        return new AuthorityProperties(Authority.IDENTITY, "k", KEY, null, null, lifetime, approval, grant, attempts, open, null);
    }

    private static void invalid(String name, org.assertj.core.api.ThrowableAssert.ThrowingCallable call) {
        assertThatIllegalArgumentException().isThrownBy(call).withMessageStartingWith("identivyr.authority." + name);
    }
}
