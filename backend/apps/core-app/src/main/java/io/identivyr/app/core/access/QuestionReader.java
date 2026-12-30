package io.identivyr.app.core.access;

import io.identivyr.app.core.access.AccessRefusal.Kind;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads {@code access-question/1} (M2-11, ADR-056 §2). Nothing is ignored, corrected or guessed: an unknown or repeated
 * field, another type, or text no source could hold refuses the question. A time sent by the client is such an unknown
 * field, so the evaluation time is always the server's (M2-R-36).
 */
public final class QuestionReader {

    static final String FORMAT = "access-question/1";
    static final String INVERSE_FORMAT = "inverse-access-question/1";
    static final String REACH_FORMAT = "access-reach-question/1";
    static final String STEPS_FORMAT = "access-steps-question/1";
    public static final int MAX_BYTES = 64 * 1024;
    static final int MAX_TEXT = 1024;
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    private static final JsonMapper JSON = JsonMapper.builder(JsonFactory.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .streamReadConstraints(StreamReadConstraints.builder().maxNestingDepth(8).build())
                    .build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private final Map<String, AccessDomain> domains;

    QuestionReader(List<AccessDomain> domains) {
        this.domains = domains.stream().collect(Collectors.toUnmodifiableMap(AccessDomain::name, Function.identity()));
    }

    public AccessQuestion read(byte[] body) {
        return read(body, FORMAT, Set.of("format", "domain", "source", "subject", "request", "hypotheses"), AccessDomain::read);
    }

    /** {@code inverse-access-question/1}: without a subject, and without hypotheses, which are about one. */
    public InverseQuestion readInverse(byte[] body) {
        return read(body, INVERSE_FORMAT, Set.of("format", "domain", "source", "request"), AccessDomain::readInverse);
    }

    /** {@code access-reach-question/1}: without a request, which is what is asked for, and without hypotheses. */
    public ReachQuestion readReach(byte[] body) {
        return read(body, REACH_FORMAT, Set.of("format", "domain", "source", "subject", "within"), AccessDomain::readReach);
    }

    /** {@code access-steps-question/1}: about one subject and nothing else. How long a chain may be is not asked, and is in the answer. */
    public StepsQuestion readSteps(byte[] body) {
        return read(body, STEPS_FORMAT, Set.of("format", "domain", "source", "subject"), AccessDomain::readSteps);
    }

    private interface Domain<Q> {

        Q read(AccessDomain domain, String source, JsonNode question);
    }

    private <Q> Q read(byte[] body, String format, Set<String> fields, Domain<Q> reader) {
        if (body.length > MAX_BYTES) {
            throw new AccessRefusal(Kind.TOO_LARGE, "question-too-large", "a question has at most " + MAX_BYTES + " bytes");
        }
        JsonNode question;
        try {
            question = JSON.readTree(body);
        } catch (JacksonException e) {
            // The cause is dropped: its message quotes the body.
            throw new AccessRefusal(Kind.MALFORMED, "not-json", "the body is one JSON object, without repeated fields");
        }
        if (question == null || !question.isObject()) {
            throw new AccessRefusal(Kind.MALFORMED, "not-json", "the body is one JSON object, without repeated fields");
        }
        only(question, "a question", fields);
        if (!format.equals(text(question, "format"))) {
            throw AccessRefusal.question("unknown-format", "the format of this question is " + format);
        }
        String name = text(question, "domain");
        AccessDomain domain = name == null ? null : domains.get(name);
        if (domain == null) {
            throw AccessRefusal.question("unknown-domain", "a question names a domain of the capabilities");
        }
        String source = text(question, "source");
        if (source == null || !SOURCE.matcher(source).matches()) {
            throw AccessRefusal.question("invalid-question", "a question names one source by its key");
        }
        return reader.read(domain, source, question);
    }

    /** Refuses every field that is not one of these; which one is not said, because it may be anything. */
    static void only(JsonNode object, String what, Set<String> fields) {
        if (!fields.containsAll(object.propertyNames())) {
            throw AccessRefusal.question("unknown-field", what + " has only the fields " + String.join(", ", fields.stream().sorted().toList()));
        }
    }

    static JsonNode object(JsonNode parent, String field, boolean required) {
        JsonNode value = parent.get(field);
        if (value == null || value.isNull()) {
            if (required) {
                throw AccessRefusal.question("invalid-question", field + " is required");
            }
            return null;
        }
        if (!value.isObject()) {
            throw AccessRefusal.question("invalid-question", field + " is an object");
        }
        return value;
    }

    /** The text of a field, or {@code null} if it is absent or null. */
    static String text(JsonNode parent, String field) {
        JsonNode value = parent.get(field);
        return value == null || value.isNull() ? null : text(value, field, true);
    }

    static List<String> texts(JsonNode parent, String field, int max) {
        JsonNode value = parent.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        if (!value.isArray() || value.size() > max) {
            throw AccessRefusal.question("invalid-question", field + " is an array of at most " + max + " names");
        }
        List<String> out = new ArrayList<>();
        value.forEach(v -> out.add(text(v, field, false)));
        return out;
    }

    /** @param emptyAllowed the core API group of Kubernetes is the empty name; a domain refuses it elsewhere */
    private static String text(JsonNode value, String field, boolean emptyAllowed) {
        if (!value.isString()) {
            throw AccessRefusal.question("invalid-question", field + " is text");
        }
        String s = value.asString();
        if (s.isBlank() && !(emptyAllowed && s.isEmpty()) || s.length() > MAX_TEXT || s.chars().anyMatch(Character::isISOControl)
                || !StandardCharsets.UTF_8.newEncoder().canEncode(s)) {
            throw AccessRefusal.question("invalid-question",
                    field + " is not blank, has no control character and at most " + MAX_TEXT + " characters");
        }
        return s;
    }
}
