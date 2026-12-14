package io.identivyr.evidence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class PayloadTest {

    @Test
    @DisplayName("Canonical form: keys sorted, no whitespace, only quote and backslash escaped, Unicode as itself")
    void canonicalForm() {
        Payload payload = Payload.builder()
                .put("zeta", "é \"q\" \\ 🙂")
                .put("alpha", 9_007_199_254_740_991L)
                .put("mid", false)
                .put("list", List.of("a", 1, true, Payload.builder().put("b", 2).put("a", 1).build()))
                .put("nested", Payload.builder().put("y", -1).build())
                .build();

        assertThat(payload.canonicalJson()).isEqualTo(
                "{\"alpha\":9007199254740991,\"list\":[\"a\",1,true,{\"a\":1,\"b\":2}],\"mid\":false,"
                        + "\"nested\":{\"y\":-1},\"zeta\":\"é \\\"q\\\" \\\\ 🙂\"}");
    }

    @Test
    @DisplayName("Canonical form does not depend on insertion order")
    void insertionOrderIsIrrelevant() {
        Payload a = Payload.builder().put("b", 1).put("a", "x").build();
        Payload b = Payload.builder().put("a", "x").put("b", 1).build();

        assertThat(a.canonicalJson()).isEqualTo(b.canonicalJson()).isEqualTo("{\"a\":\"x\",\"b\":1}");
        assertThat(a).isEqualTo(b);
        assertThat(Payload.empty().canonicalJson()).isEqualTo("{}");
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"password", "adminPassword", "client_secret", "accessToken", "refresh_token", "authorization",
            "cookie", "credentials", "privateKey", "apiKey", "aws_access_key", "bearer", "otp", "totp", "pin", "jwt"})
    @DisplayName("SR-027/ST25: keys that name a credential are rejected")
    void secretKeysAreRejected(String key) {
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put(key, "x"))
                .withMessageContaining("credential");
    }

    /**
     * Secret-shaped values. The JWT-shaped one is assembled at run time, so that the repository
     * holds no token-like literal for the secret scanner to report; it is not a real token.
     */
    static Stream<String> secretShapedValues() {
        String jwtShaped = String.join(".", "eyJhbGciOiJSUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJl");
        return Stream.of("Bearer abc.def", jwtShaped, "-----BEGIN PRIVATE KEY-----");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("secretShapedValues")
    @DisplayName("SR-027/ST25: values that look like a bearer token, JWT or PEM block are rejected")
    void secretValuesAreRejected(String value) {
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("note", value))
                .withMessageContaining("credential");
    }

    @Test
    @DisplayName("Ordinary keys that merely contain short words are accepted")
    void ordinaryKeysAreAccepted() {
        assertThat(Payload.builder().put("footprint", "x").put("options", 1).put("keyId", "k1").build().entries())
                .containsOnlyKeys("footprint", "options", "keyId");
    }

    @Test
    @DisplayName("Invalid keys, nulls, control characters, unpaired surrogates and unsafe integers are rejected")
    void invalidValuesAreRejected() {
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("Upper", 1));
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("with space", 1));
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("é", 1));
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("a", (String) null));
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("a", "line\nbreak"));
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("a", "\uD83D"));
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("a", 1L << 53));
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("a", List.of(1.5)));
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("a", 1).put("a", 2));
    }

    @Test
    @DisplayName("Size, entry, string, list and depth limits are enforced")
    void limitsAreEnforced() {
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("a", "x".repeat(1025)));
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("a", java.util.Collections.nCopies(65, 1)));
        var many = Payload.builder();
        for (int i = 0; i < 64; i++) {
            many.put("k" + i, i);
        }
        assertThatIllegalArgumentException().isThrownBy(() -> many.put("k64", 64));

        Payload level4 = Payload.builder().put("d", 1).build();
        Payload level3 = Payload.builder().put("c", level4).build();
        Payload level2 = Payload.builder().put("b", level3).build();
        assertThat(Payload.builder().put("a", level2).build().canonicalJson())
                .isEqualTo("{\"a\":{\"b\":{\"c\":{\"d\":1}}}}");
        Payload level1 = Payload.builder().put("a", level2).build();
        assertThatIllegalArgumentException().isThrownBy(() -> Payload.builder().put("x", level1).build())
                .withMessageContaining("nesting");

        var big = Payload.builder();
        for (int i = 0; i < 17; i++) {
            big.put("k" + i, "x".repeat(1000));
        }
        assertThatIllegalArgumentException().isThrownBy(big::build).withMessageContaining("bytes");
    }
}
