package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.app.core.access.AccessApiProperties;
import io.identivyr.app.core.access.AccessEvaluationService;
import io.identivyr.app.core.access.AccessQuestion;
import io.identivyr.app.core.access.AccessRefusal;
import io.identivyr.app.core.access.Asker;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.TestQuestions;
import io.identivyr.platform.security.metrics.Metrics;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The bound that the service itself puts on the work of a forward question, on a source that really goes beyond it. */
class ForwardWorkLimitIT {

    @Test
    @DisplayName("A long chain of roles: a direct access is still confirmed, and a question that needs every step is refused, never denied")
    void longChainOfRoles() {
        try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
            ProjectionLab lab = InverseData.database(new ProjectionLab(db), "pg");
            assertThat(ForwardPerformanceIT.chain(lab, "pg", 950).publish()).isEqualTo("PUBLISHED");
            var projection = lab.projection();
            var service = new AccessEvaluationService(new SourceLoader(projection, new Bounds(1, 100_000, 10_000, 500, Duration.ofMinutes(1))), projection,
                    List.of(), null, new Metrics(), new AccessApiProperties(null, null));

            var direct = (AccessQuestion.Answer) service.evaluate(question("SELECT"), new Asker("admin", () -> true));
            assertThat(direct.result().outcome()).isEqualTo(Outcome.CONFIRMED);
            assertThat(direct.direct()).isNull();
            assertThatThrownBy(() -> service.evaluate(question("DELETE"), new Asker("admin", () -> true))).isInstanceOfSatisfying(AccessRefusal.class,
                    r -> assertThat(r.kind() + " " + r.code()).isEqualTo("BOUND work-limit"));
        }
    }

    private static AccessQuestion question(String privilege) {
        return TestQuestions.read("""
                {"format":"access-question/1","domain":"postgresql-privileges","source":"pg","subject":{"kind":"role","nativeId":"20000"},
                "request":{"privilege":"%s","type":"pg.relation","nativeId":"schema:app.s/5.40000"}}""".formatted(privilege));
    }
}
