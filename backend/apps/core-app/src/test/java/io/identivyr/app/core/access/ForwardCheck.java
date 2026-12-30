package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Denied;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.AccessResult.Unknown;
import io.identivyr.access.Reason;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.app.core.access.AccessQuestion.Answer;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.json.JsonMapper;

/**
 * Laboratory tooling of M2-13, not a test and not product code: a forward question answered as the access API answers it, from what was loaded,
 * and what the potential access of M2-11-b may change in the answer of the direct evaluator (ADR-055 B3).
 */
public final class ForwardCheck {

    private static final JsonMapper JSON = new JsonMapper();

    private ForwardCheck() {
    }

    /** The question goes through the reader of the API. Only HTTP, the turn and the writing of the document are left out. */
    public static Answer answer(Loaded loaded, String domain, String source, Map<String, Object> subject, Map<String, Object> request,
            Map<String, Object> hypotheses) {
        String question = JSON.writeValueAsString(Map.of("format", QuestionReader.FORMAT, "domain", domain, "source", source, "subject", subject,
                "request", request, "hypotheses", hypotheses));
        return (Answer) TestQuestions.read(question).evaluator().answer(loaded, null, InverseEvaluator.MAX_WORK);
    }

    /** What is not as it has to be; empty if everything is. */
    public static List<String> wrong(AccessResult direct, Answer answer) {
        AccessResult now = answer.result();
        String change = direct.outcome() + " to " + now.outcome();
        List<String> out = new ArrayList<>();
        if (!now.query().equals(direct.query())) {
            out.add("another question is answered");
        }
        if (now.outcome() == Outcome.POTENTIAL) {
            if (direct.outcome() == Outcome.CONFIRMED) {
                out.add(change);
            }
            if (now.definitive()) {
                out.add("a definitive POTENTIAL");
            }
            if (answer.direct() == null || !answer.direct().equals(direct)) {
                out.add("the direct access beside a POTENTIAL is not what the direct evaluator says");
            }
            return out;
        }
        if (now.outcome() != direct.outcome()) {
            out.add(change);
            return out;
        }
        if (now instanceof Confirmed a && direct instanceof Confirmed b && !a.witness().equals(b.witness())) {
            out.add("a CONFIRMED with another derivation");
        }
        // A DENIED may rest on more entries than before, and so be less certain, but never more.
        if (now.definitive() && !direct.definitive()) {
            out.add("a definitive " + now.outcome() + " that was not");
        }
        if (now instanceof Denied a && direct instanceof Denied b && !a.limits().containsAll(b.limits())) {
            out.add("a DENIED without a limit that it had");
        }
        if (now instanceof Unknown && !now.reasons().containsAll(direct.reasons())) {
            Set<Reason> lost = new HashSet<>(direct.reasons());
            now.reasons().forEach(lost::remove);
            out.add("an UNKNOWN without reasons that it had: " + lost.stream().map(Reason::code).distinct().sorted().toList());
        }
        return out;
    }
}
