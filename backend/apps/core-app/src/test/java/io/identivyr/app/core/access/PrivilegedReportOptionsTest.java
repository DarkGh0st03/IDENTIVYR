package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.app.core.access.PrivilegedReport.Options;
import org.junit.jupiter.api.Test;

/** The options of privileged-report: what is accepted, and what is refused (exit 3). */
class PrivilegedReportOptionsTest {

    private static final String P = "--identivyr.privileged-report.";

    @Test
    void theDefaultIsJsonWithNoFilter() {
        Options o = Options.of(new String[] {});
        assertThat(o.text()).isFalse();
        assertThat(o.source()).isEmpty();
        assertThat(o.system()).isEmpty();
    }

    @Test
    void textFormatAndTheTwoFiltersAreRead() {
        Options o = Options.of(new String[] {P + "format=text", P + "source=k8s", P + "system=kubernetes"});
        assertThat(o.text()).isTrue();
        assertThat(o.source()).contains("k8s");
        assertThat(o.system()).contains("kubernetes");
    }

    @Test
    void everyKnownSystemIsAccepted() {
        for (String s : new String[] {"kubernetes", "postgresql", "directory"}) {
            assertThat(Options.of(new String[] {P + "system=" + s}).system()).contains(s);
        }
    }

    @Test
    void anUnrelatedSpringOptionIsIgnored() {
        Options o = Options.of(new String[] {"--spring.datasource.url=jdbc:x", "--logging.level.root=WARN", P + "format=text"});
        assertThat(o.text()).isTrue();
    }

    @Test
    void anUnknownFormatIsRefused() {
        assertRefused(P + "format=xml");
    }

    @Test
    void anUnknownSystemIsRefused() {
        assertRefused(P + "system=windows");
    }

    @Test
    void aFilterWithNoValueIsRefused() {
        assertRefused(P + "source=");
        assertRefused(P + "format");
    }

    @Test
    void repeatingAnOptionIsRefused() {
        assertRefused(P + "format=json", P + "format=text");
    }

    @Test
    void anUnknownOptionThatLooksMeantForThisCommandIsRefused() {
        assertRefused(P + "limit=10"); // name under the command's own prefix but not an option it has
        assertRefused("--identivyr.privilegedReport.format=json");
    }

    @Test
    void aRefusedOptionMakesTheCommandExitWithThree() {
        // Options.of refuses before Spring starts, so run() needs no database to map the refusal to exit status 3.
        assertThat(PrivilegedReport.run(new String[] {P + "format=xml"}, java.util.Map.of())).isEqualTo(3);
    }

    private static void assertRefused(String... args) {
        assertThatThrownBy(() -> Options.of(args)).isInstanceOf(EvaluationRefusedException.class)
                .extracting(e -> ((EvaluationRefusedException) e).bound()).isEqualTo("option-not-valid");
    }
}
