package io.identivyr.app.core.access;

import java.nio.charset.StandardCharsets;

/** Questions as the API reads them, for tests of other packages. */
public final class TestQuestions {

    private TestQuestions() {
    }

    public static AccessQuestion read(String json) {
        return new AccessApiConfiguration().accessQuestionReader().read(json.getBytes(StandardCharsets.UTF_8));
    }
}
