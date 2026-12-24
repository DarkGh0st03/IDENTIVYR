package io.identivyr.app.approvalauthority.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.net.URI;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class WebPropertiesTest {

    private static final String ORIGIN = "http://approval.localhost:8083";
    private static final String ISSUER = "https://idp.example/realms/r";

    @Test
    void theDefaultsAreThoseOfTheStepUpRule() {
        WebProperties p = of(ORIGIN, ISSUER, null, null, null, null);
        assertThat(p.decisionMaxAge()).isEqualTo(Duration.ofMinutes(5));
        assertThat(p.decisionLifetime()).isEqualTo(Duration.ofSeconds(10));
        assertThat(p.sessionMaxAge()).isEqualTo(Duration.ofMinutes(30));
        assertThat(p.timeout()).isEqualTo(Duration.ofSeconds(5));
        assertThat(p.endpoint("token")).isEqualTo(ISSUER + "/protocol/openid-connect/token");
        assertThat(p.toString()).doesNotContain("the-secret");
    }

    @Test
    void onlyHttpsOrLoopbackAddressesAreTrusted() {
        for (String good : new String[] {"https://a.example", "http://localhost:1", "http://127.0.0.1:1", "http://[::1]:1"}) {
            of(good, good, null, null, null, null);
        }
        for (String bad : new String[] {"http://a.example", "http://localhost.example", "ftp://localhost", "https://u@a.example", "https://a.example?x",
            "https://a.example#x", "/approval", "https:opaque"}) {
            invalid("public-origin", bad, ISSUER);
            invalid("issuer", ORIGIN, bad);
        }
        invalid("public-origin", "https://a.example/", ISSUER);
        invalid("public-origin", null, ISSUER);
    }

    @Test
    void theLimitsCannotBeWidenedAtWill() {
        assertThatIllegalArgumentException().isThrownBy(() -> of(ORIGIN, ISSUER, Duration.ofMinutes(16), null, null, null)).withMessageContaining("decision-max-age");
        assertThatIllegalArgumentException().isThrownBy(() -> of(ORIGIN, ISSUER, null, Duration.ofSeconds(61), null, null)).withMessageContaining("decision-lifetime");
        assertThatIllegalArgumentException().isThrownBy(() -> of(ORIGIN, ISSUER, null, null, Duration.ofHours(9), null)).withMessageContaining("session-max-age");
        assertThatIllegalArgumentException().isThrownBy(() -> of(ORIGIN, ISSUER, null, null, null, Duration.ZERO)).withMessageContaining("timeout");
        for (int blank = 0; blank < 3; blank++) {
            String[] v = {"client", "the-secret", "mfa"};
            v[blank] = blank == 1 ? null : " ";
            assertThatIllegalArgumentException().isThrownBy(() -> new WebProperties(URI.create(ORIGIN), URI.create(ISSUER), v[0], v[1], v[2],
                    null, null, null, null)).withMessageContaining("is required");
        }
    }

    @Test
    void textNeverBecomesMarkup() {
        String hostile = "<script>alert(1)</script>\" onload='x' &lt;";
        assertThat(new Page().html("<td>").text(hostile).html("</td>").toString())
                .isEqualTo("<td>&lt;script&gt;alert(1)&lt;/script&gt;&quot; onload=&#39;x&#39; &amp;lt;</td>");
        assertThat(Page.goOn("t", "/a\"><b>")).doesNotContain("<b>");
    }

    private static void invalid(String name, String origin, String issuer) {
        assertThatIllegalArgumentException().as(origin + " " + issuer).isThrownBy(() -> of(origin, issuer, null, null, null, null))
                .withMessageStartingWith("identivyr.authority.web." + name);
    }

    private static WebProperties of(String origin, String issuer, Duration age, Duration decision, Duration session, Duration timeout) {
        return new WebProperties(origin == null ? null : URI.create(origin), URI.create(issuer), "client", "the-secret", "mfa", age, decision, session, timeout);
    }
}
