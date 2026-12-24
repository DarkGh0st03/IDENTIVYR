package io.identivyr.app.core.access;

import java.util.Objects;

/**
 * No answer about access was given (M2-11, ADR-056). It is about the request or the system and never about the subject:
 * nothing of it may be read as DENIED or UNKNOWN. {@code code} is stable and kebab-case. {@code why} is a fixed text of the
 * product or of an evaluator, for the caller only: it is not logged and not audited.
 */
public final class AccessRefusal extends RuntimeException {

    public enum Kind {
        /** The body is not one JSON object. */
        MALFORMED,
        TOO_LARGE,
        NOT_JSON_MEDIA_TYPE,
        /** The question is not one of the format, cannot be a real request, or is not supported. */
        QUESTION,
        /** A bound of the load or of the evaluation. */
        BOUND,
        /** Another evaluation is running. */
        BUSY,
        /** The source could not be read. */
        NOT_LOADABLE,
        /** A defect: nothing is known about the answer. */
        FAILED
    }

    private final Kind kind;
    private final String code;
    private final boolean sourceKnown;

    AccessRefusal(Kind kind, String code, String why) {
        this(kind, code, why, false);
    }

    /** @param sourceKnown whether the projection knows the source of the question, so that its key may be recorded */
    AccessRefusal(Kind kind, String code, String why, boolean sourceKnown) {
        super(Objects.requireNonNull(why, "why"), null, false, false);
        this.kind = Objects.requireNonNull(kind, "kind");
        this.code = Objects.requireNonNull(code, "code");
        this.sourceKnown = sourceKnown;
    }

    static AccessRefusal question(String code, String why) {
        return new AccessRefusal(Kind.QUESTION, code, why);
    }

    public static AccessRefusal questionInUrl() {
        return question("question-in-url", "a question is in the body: the URL has no parameters");
    }

    public static AccessRefusal notJsonMediaType() {
        return new AccessRefusal(Kind.NOT_JSON_MEDIA_TYPE, "not-json-media-type", "a question is sent as application/json");
    }

    public static AccessRefusal failed() {
        return new AccessRefusal(Kind.FAILED, "evaluation-failed", "the evaluation failed: nothing is concluded");
    }

    public Kind kind() {
        return kind;
    }

    public String code() {
        return code;
    }

    public boolean sourceKnown() {
        return sourceKnown;
    }
}
