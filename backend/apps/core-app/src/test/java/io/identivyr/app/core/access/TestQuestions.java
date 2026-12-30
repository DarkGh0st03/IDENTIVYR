package io.identivyr.app.core.access;

import java.nio.charset.StandardCharsets;

/** Questions as the API reads them, for tests of other packages. */
public final class TestQuestions {

    private TestQuestions() {
    }

    public static AccessQuestion read(String json) {
        return new AccessApiConfiguration().accessQuestionReader().read(json.getBytes(StandardCharsets.UTF_8));
    }

    public static ReachQuestion readReach(String json) {
        return new AccessApiConfiguration().accessQuestionReader().readReach(json.getBytes(StandardCharsets.UTF_8));
    }

    public static StepsQuestion readSteps(String json) {
        return new AccessApiConfiguration().accessQuestionReader().readSteps(json.getBytes(StandardCharsets.UTF_8));
    }
}
