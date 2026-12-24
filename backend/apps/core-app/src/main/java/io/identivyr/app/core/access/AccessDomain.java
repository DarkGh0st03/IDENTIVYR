package io.identivyr.app.core.access;

import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import tools.jackson.databind.JsonNode;

/** One evaluator as the read API offers it. The API adds nothing to what the evaluator says; a domain only translates. */
interface AccessDomain {

    List<String> INVERSE_LIMITS = List.of(
            "a list says nothing about a subject that is not in it: subjectSet says whether there can be one",
            "subjects are those the source names: a group is one subject, and no subject is matched to a person",
            "denied subjects are counted, not listed",
            "nothing is known about the subjects in notEvaluated: the work of one question is bounded",
            "POTENTIAL is not evaluated: that list is empty whatever a subject could give itself");

    /** What a POTENTIAL is not, among the limits of every domain that has it. */
    String POTENTIAL = "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is "
            + "in directAccess";

    /** The limits of a list in a domain whose forward question does look for a step. */
    static List<String> withoutSteps(List<String> limits) {
        return Stream.of(INVERSE_LIMITS.stream(), Stream.of("a subject that is counted as denied, or listed as unknown, can have a POTENTIAL "
                + "answer to the forward question"), limits.stream()).flatMap(s -> s).toList();
    }

    /** As a question names it. */
    String name();

    /** The connector type of the sources it can be asked about. */
    String connectorType();

    /** What can be asked and what an answer never covers. Without the sources. */
    Map<String, Object> capabilities();

    /** What no answer of this evaluator covers, whatever it is. */
    List<String> limits();

    /**
     * Reads the question of this domain. The fields common to all domains were read before.
     *
     * @throws AccessRefusal if it is not one, or could not be a real request
     */
    AccessQuestion read(String source, JsonNode question);

    /** What no list of subjects covers, whatever it holds. */
    default List<String> inverseLimits() {
        return Stream.concat(INVERSE_LIMITS.stream(), limits().stream()).toList();
    }

    /**
     * Reads "who has this access?". The request has the form it has in {@link #read}.
     *
     * @throws AccessRefusal if it is not one, or could not be a real request
     */
    InverseQuestion readInverse(String source, JsonNode question);
}
