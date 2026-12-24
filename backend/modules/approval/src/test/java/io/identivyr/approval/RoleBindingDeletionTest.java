package io.identivyr.approval;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class RoleBindingDeletionTest {

    private static final String DOCUMENT = Fixtures.DOCUMENT;

    @Test
    @DisplayName("SR-019: the canonical document and its digest equal those of an independent implementation")
    void knownAnswer() {
        assertThat(new String(Fixtures.operation().canonicalBytes(), StandardCharsets.UTF_8)).isEqualTo(DOCUMENT);
        assertThat(Fixtures.operation().digest()).isEqualTo(Fixtures.DIGEST);
        assertThat(parse(DOCUMENT)).isEqualTo(Fixtures.operation());
    }

    @ParameterizedTest
    @DisplayName("SR-019, SR-020: a change of any field changes the digest")
    @CsvSource({
        "6f1c2a34, 7f1c2a34", "11111111-aaaa, 11111112-aaaa", "executor/kubernetes, executor/other", "G03, G04",
        "kubernetes-lab, kubernetes-prod", "c0a80001, c0a80002", "payments, billing", "ci\\\"deploy, ci2deploy",
        "d0a80001, d0a80002", "ClusterRole, Role", "system:edit, system:view", "deployer.v2, deployer.v3",
        "\"serviceAccountNamespace\":\"ci\", \"serviceAccountNamespace\":\"cd\"", "1798020000, 1798020001",
        "1798106400, 1798106401"})
    void everyFieldIsCovered(String from, String to) {
        // The CSV reader leaves inner quotes alone; the escaped one is written as in the document.
        assertThat(DOCUMENT).contains(from);
        RoleBindingDeletion changed = parse(DOCUMENT.replace(from, to));

        assertThat(changed).isNotEqualTo(Fixtures.operation());
        assertThat(changed.digest()).isNotEqualTo(Fixtures.DIGEST);
    }

    @Test
    @DisplayName("One text per operation: another key order, whitespace, duplicate, escape or trailing text is refused")
    void onlyTheCanonicalFormIsRead() {
        List<String> texts = List.of(
                DOCUMENT.replace("{\"clusterUid\"", "{ \"clusterUid\""),
                DOCUMENT + " ",
                DOCUMENT + "{}",
                DOCUMENT.replace("\"source\":\"kubernetes-lab\"", "\"source\":\"hr\",\"source\":\"kubernetes-lab\""),
                DOCUMENT.replace("payments", "\\payments"),
                DOCUMENT.replace("payments", "\\u0070ayments"),
                DOCUMENT.replace("1798020000", "01798020000"),
                DOCUMENT.replace("1798020000", "1798020000.0"),
                DOCUMENT.replace("1798020000", "-1798020000"),
                DOCUMENT.replace("1798020000", "\"1798020000\""),
                DOCUMENT.replace("\"payments\"", "1"),
                DOCUMENT.replace("\"payments\"", "null"),
                DOCUMENT.replace("\"payments\"", "[\"payments\"]"),
                DOCUMENT.substring(0, DOCUMENT.length() - 1),
                DOCUMENT.replace("payments", "p\u00e4yments"),
                "{}", "", "[]", "{\"a\"", "{\"a\":\"");

        for (String text : texts) {
            assertThatIllegalArgumentException().as(text).isThrownBy(() -> parse(text));
        }
        assertThatIllegalArgumentException().isThrownBy(() -> RoleBindingDeletion.parse(null));
        assertThatIllegalArgumentException().isThrownBy(() -> parse("{\"a\":\"" + "x".repeat(CanonicalJson.MAX_BYTES) + "\"}"));
    }

    @Test
    @DisplayName("ADR-026: another type or schema, a missing field and an extra field are refused")
    void onlyThisOperationIsRead() {
        List<String> texts = List.of(
                DOCUMENT.replace("role-binding.delete", "role-binding.create"),
                DOCUMENT.replace("identivyr.operation/1", "identivyr.operation/2"),
                DOCUMENT.replace(",\"namespace\":\"payments\"", ""),
                DOCUMENT.replace(",\"createdAt\":", ",\"command\":\"x\",\"createdAt\":"),
                DOCUMENT.replace("\"ClusterRole\"", "\"User\""),
                DOCUMENT.replace("6f1c2a34-", "6F1C2A34-"),
                DOCUMENT.replace("6f1c2a34-5b6d-4e7f-8a90-b1c2d3e4f506", "1-1-1-1-1"));

        for (String text : texts) {
            assertThat(text).isNotEqualTo(DOCUMENT);
            assertThatIllegalArgumentException().as(text).isThrownBy(() -> parse(text));
        }
    }

    @ParameterizedTest
    @DisplayName("A name that Kubernetes could not have, or that could deceive a reader, is refused")
    @ValueSource(strings = {"", ".", "..", "a/b", "a%2fb", "a b", "a\nb", "\u202eadmin", "\u0430dmin", "a\u007f"})
    void names(String name) {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> Fixtures.operation("payments", name, Instant.ofEpochSecond(1_798_106_400L)));
    }

    @ParameterizedTest
    @DisplayName("Each field is checked on its own")
    @CsvSource({
        "11111111-aaaa-4bbb-8ccc-222222222222, a b", "11111111-aaaa-4bbb-8ccc-222222222222, <b>",
        "spiffe://identivyr.lab/executor/kubernetes, https://identivyr.lab/x", "spiffe://identivyr.lab/executor/kubernetes, spiffe://identivyr.lab",
        "G03:kind-lab:0001, a b", "G03:kind-lab:0001, <x>", "kubernetes-lab, Lab", "c0a80001-0000-4000-8000-000000000001, a/b",
        "d0a80001-0000-4000-8000-000000000002, a/b", "system:edit, a/b", "system:edit, ..",
        "\"serviceAccountNamespace\":\"ci\", \"serviceAccountNamespace\":\"c.i\"", "deployer.v2, deployer..v2", "deployer.v2, Deployer",
        "1798106400, 253402300800"})
    void eachFieldIsChecked(String from, String to) {
        assertThat(DOCUMENT).contains(from);
        assertThatIllegalArgumentException().isThrownBy(() -> parse(DOCUMENT.replace(from, to)));
    }

    @ParameterizedTest
    @DisplayName("Each length limit is exact")
    @CsvSource({"11111111-aaaa-4bbb-8ccc-222222222222, 64", "G03:kind-lab:0001, 200", "kubernetes-lab, 63",
        "c0a80001-0000-4000-8000-000000000001, 64", "d0a80001-0000-4000-8000-000000000002, 64", "system:edit, 253", "deployer.v2, 253"})
    void lengths(String value, int max) {
        String longest = "x".repeat(max);
        assertThat(parse(DOCUMENT.replace(value, longest))).isNotNull();
        assertThatIllegalArgumentException().isThrownBy(() -> parse(DOCUMENT.replace(value, longest + "x")));
    }

    @Test
    void serviceIdentityLengths() {
        String executor = "spiffe://" + "d".repeat(64) + ("/" + "p".repeat(63)).repeat(4);
        assertThat(parse(DOCUMENT.replace(Fixtures.EXECUTOR, executor)).executor()).isEqualTo(executor);
        for (String longer : List.of(executor.replace("//d", "//dd"), executor + "p", executor + "/p")) {
            assertThatIllegalArgumentException().isThrownBy(() -> parse(DOCUMENT.replace(Fixtures.EXECUTOR, longer)));
        }
    }

    @Test
    @DisplayName("Times go from 1970 to the end of 9999, in whole seconds")
    void times() {
        assertThat(parse(DOCUMENT.replace("1798020000", "0").replace("1798106400", "253402300799")).createdAt())
                .isEqualTo(Instant.EPOCH);
        RoleBindingDeletion o = Fixtures.operation();
        for (Instant created : List.of(Instant.ofEpochSecond(-1), o.createdAt().plusMillis(1))) {
            assertThatIllegalArgumentException().isThrownBy(() -> new RoleBindingDeletion(o.operationId(), o.requester(), o.executor(),
                    o.finding(), o.source(), o.clusterUid(), o.namespace(), o.name(), o.uid(), o.roleKind(), o.roleName(),
                    o.serviceAccountNamespace(), o.serviceAccountName(), created, o.expiresAt()));
        }
    }

    @Test
    void canonicalJsonLimits() {
        String empty = "{\"a\":\"\"}";
        String largest = "{\"a\":\"" + "x".repeat(CanonicalJson.MAX_BYTES - empty.length()) + "\"}";
        assertThat(CanonicalJson.read(largest.getBytes(StandardCharsets.UTF_8))).containsKey("a");
        assertThatIllegalArgumentException().isThrownBy(() ->
                CanonicalJson.read(largest.replace("\"}", "x\"}").getBytes(StandardCharsets.UTF_8)));
        for (long n : new long[] {0, 9_007_199_254_740_991L}) {
            assertThat(CanonicalJson.read(CanonicalJson.write(Map.of("a", n)))).isEqualTo(Map.of("a", n));
        }
        for (Object value : new Object[] {-1L, 9_007_199_254_740_992L, 1, true, "\u001f", "\u007f", "\u00e4"}) {
            assertThatIllegalArgumentException().as("%s", value).isThrownBy(() -> CanonicalJson.write(Map.of("a", value)));
        }
        assertThat(CanonicalJson.write(Map.of("a", " ~"))).isEqualTo("{\"a\":\" ~\"}".getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void limits() {
        Instant end = Instant.ofEpochSecond(1_798_106_400L);
        assertThat(Fixtures.operation("payments", "x".repeat(253), end).name()).hasSize(253);
        assertThatIllegalArgumentException().isThrownBy(() -> Fixtures.operation("payments", "x".repeat(254), end));
        assertThat(Fixtures.operation("n".repeat(63), "x", end).namespace()).hasSize(63);
        assertThatIllegalArgumentException().isThrownBy(() -> Fixtures.operation("n".repeat(64), "x", end));
        assertThatIllegalArgumentException().isThrownBy(() -> Fixtures.operation("Payments", "x", end));
        // It must end after it was created, in whole seconds.
        Instant created = Fixtures.operation().createdAt();
        assertThat(Fixtures.operation("payments", "x", created.plusSeconds(1)).expiresAt()).isEqualTo(created.plusSeconds(1));
        assertThatIllegalArgumentException().isThrownBy(() -> Fixtures.operation("payments", "x", created));
        assertThatIllegalArgumentException().isThrownBy(() -> Fixtures.operation("payments", "x", end.plusMillis(1)));
        assertThatIllegalArgumentException().isThrownBy(() -> Fixtures.operation("payments", "x", Instant.MAX));
    }

    @Test
    @DisplayName("Every printable character a name may have survives the round trip")
    void everyNameCharacter() {
        Set<String> digests = new HashSet<>();
        for (char c = '!'; c <= '~'; c++) {
            if (c == '/' || c == '%') {
                continue;
            }
            RoleBindingDeletion operation = Fixtures.operation("payments", "a" + c, Instant.ofEpochSecond(1_798_106_400L));
            assertThat(RoleBindingDeletion.parse(operation.canonicalBytes())).isEqualTo(operation);
            digests.add(operation.digest());
        }
        assertThat(digests).hasSize('~' - '!' + 1 - 2);
    }

    private static RoleBindingDeletion parse(String text) {
        return RoleBindingDeletion.parse(text.getBytes(StandardCharsets.UTF_8));
    }
}
