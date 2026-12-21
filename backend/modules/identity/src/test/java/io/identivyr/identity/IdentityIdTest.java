package io.identivyr.identity;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/**
 * C-54: the canonical identity identifier encoding (R05). The vectors were computed by an independent
 * implementation (Python {@code hashlib} and {@code base64.b32encode}) of the encoding as specified in the
 * ADR-043 §2, not by this code.
 */
class IdentityIdTest {

    @Test
    void knownVectors() {
        assertThat(IdentityId.of("hr", "hr.employee", "e1001")).isEqualTo("idv-identity:v1:iyi6ueapfo6esucuayernhnfexcp4gic");
        assertThat(IdentityId.of("hr", "hr.employee", "E1001")).isEqualTo("idv-identity:v1:q4cjrftf3yu52r6jmy7qs44srlctqac2");
        assertThat(IdentityId.of("hr", "hr.employee", "00042")).isEqualTo("idv-identity:v1:yyb7gjvxgoozop7upparqwusz6gfftiz");
        assertThat(IdentityId.of("hr-é", "hr.employee", "ü:1"))
                .isEqualTo("idv-identity:v1:7rw6maz2p6nc7vqng3bywcmfpatgv2hn");
    }

    @Test
    void fieldBoundariesCannotBeShifted() {
        // "hr" + "hr.employee" and "h" + "rhr.employee" concatenate to the same text; the lengths keep them apart.
        assertThat(IdentityId.of("h", "rhr.employee", "e1001")).isEqualTo("idv-identity:v1:j6s466hno3l3xjnd6aacb7cgm3zshjb4")
                .isNotEqualTo(IdentityId.of("hr", "hr.employee", "e1001"));
    }

    @Test
    void identifiersAreWellFormedAndCaseSensitiveInTheirInput() {
        String id = IdentityId.of("hr", "hr.employee", "e1001");
        assertThat(IdentityId.isWellFormed(id)).isTrue();
        assertThat(id).hasSize(IdentityId.PREFIX.length() + 32);
        assertThat(IdentityId.isWellFormed("idv-identity:v1:IYI6UEAPFO6ESUCUAYERNHNFEXCP4GIC")).isFalse();
        assertThat(IdentityId.isWellFormed("idv-identity:v2:iyi6ueapfo6esucuayernhnfexcp4gic")).isFalse();
        assertThat(IdentityId.isWellFormed(null)).isFalse();
    }

    @Test
    void base32MatchesRfc4648TestVectorsInLowerCaseWithoutPadding() {
        assertThat(IdentityId.base32("".getBytes())).isEmpty();
        assertThat(IdentityId.base32("f".getBytes())).isEqualTo("my");
        assertThat(IdentityId.base32("fo".getBytes())).isEqualTo("mzxq");
        assertThat(IdentityId.base32("foo".getBytes())).isEqualTo("mzxw6");
        assertThat(IdentityId.base32("foob".getBytes())).isEqualTo("mzxw6yq");
        assertThat(IdentityId.base32("fooba".getBytes())).isEqualTo("mzxw6ytb");
        assertThat(IdentityId.base32("foobar".getBytes())).isEqualTo("mzxw6ytboi");
    }
}
