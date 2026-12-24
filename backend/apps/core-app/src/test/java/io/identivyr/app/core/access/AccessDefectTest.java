package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.app.core.api.AccessController;
import io.identivyr.app.core.audit.AdminApiEndpoints;
import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.evidence.LedgerEventDraft;
import io.identivyr.observation.projection.CurrentStateProjection;
import java.nio.charset.StandardCharsets;
import io.identivyr.platform.security.metrics.Metrics;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;

/** A defect while a question is answered: no answer, no quote of the question in the log, and the place is free (M2-11). */
@ExtendWith(OutputCaptureExtension.class)
class AccessDefectTest {

    @ParameterizedTest
    @ValueSource(classes = {IllegalStateException.class, NumberFormatException.class, IllegalArgumentException.class, NullPointerException.class})
    @DisplayName("An unexpected exception gives 500 with a code; its message, which may quote the question, goes nowhere")
    void defect(Class<? extends RuntimeException> type, CapturedOutput output) throws Exception {
        CurrentStateProjection broken = new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                try {
                    throw type.getConstructor(String.class).newInstance("For input string: canary-user");
                } catch (ReflectiveOperationException e) {
                    throw new AssertionError(e);
                }
            }
        };
        List<LedgerEventDraft> events = new ArrayList<>();
        List<AccessDomain> domains = List.of(new KubernetesDomain());
        var service = new AccessEvaluationService(new SourceLoader(broken, new SourceLoadingProperties(null, null, null, null, null).bounds()), broken, domains, null, new Metrics(), new AccessApiProperties(null, null));
        var controller = new AccessController(service, new QuestionReader(domains), new AdminAuditRecorder(draft -> {
            events.add(draft);
            return null;
        }, Clock.systemUTC(), new AdminApiEndpoints(Set.of())));
        Jwt admin = Jwt.withTokenValue("t").header("alg", "none").subject("8a3c5b0e-0000-4000-8000-000000000001").build();
        MockHttpServletRequest request = new MockHttpServletRequest("POST", AccessController.EVALUATIONS_PATH);
        request.setContentType("application/json;charset=UTF-8");
        request.setContent(QuestionReaderTest.GET_PODS.replace("alice", "canary-user").getBytes(StandardCharsets.UTF_8));

        var response = controller.evaluate(admin, request);

        assertThat(response.getStatusCode().value()).isEqualTo(500);
        assertThat(response.getBody()).containsEntry("code", "evaluation-failed").doesNotContainKey("outcome");
        assertThat(response.getBody().toString()).doesNotContain("canary");
        assertThat(events).singleElement().satisfies(e -> assertThat(e.payload().canonicalJson()).contains("evaluation-failed").doesNotContain("canary"));
        assertThat(output.getAll()).contains("Access evaluation failed: " + type.getName()).doesNotContain("canary");
        assertThat(service.<Integer>withPlace(() -> 1)).isEqualTo(1);
        assertThatThrownBy(() -> service.withPlace(() -> service.withPlace(() -> 1))).isInstanceOf(AccessRefusal.class);
    }
}
