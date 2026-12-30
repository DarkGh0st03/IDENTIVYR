package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult.Outcome;
import java.time.Instant;
import java.util.Map;

/** The answer to a question about one subject: of one layer, or of three with their composition. */
public sealed interface ForwardAnswer permits AccessQuestion.Answer, RowAnswer {

    Outcome outcome();

    Instant evaluatedAt();

    /** As it is sent to whoever asked. */
    Map<String, Object> document(AccessQuestion question);
}
