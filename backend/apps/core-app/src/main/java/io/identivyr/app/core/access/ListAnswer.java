package io.identivyr.app.core.access;

import io.identivyr.access.EvaluationProvenance;
import java.util.Map;

/** The answer to a question that is answered by a list: what a subject reaches, or whom it could become. Each kind has its own document. */
public interface ListAnswer {

    EvaluationProvenance provenance();

    /** Whether the current evidence leaves out nothing of what was asked. */
    boolean complete();

    /** Whether something was not examined because the work for the question was spent. */
    boolean workLimit();

    /** As it is sent to whoever asked. */
    Map<String, Object> document(AskedQuestion question);
}
