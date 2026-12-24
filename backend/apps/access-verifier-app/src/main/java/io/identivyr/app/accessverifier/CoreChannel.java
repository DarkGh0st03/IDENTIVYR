package io.identivyr.app.accessverifier;

import io.identivyr.remediation.AccessQuestion;
import io.identivyr.remediation.RolePermissions.Answer;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** The core's service listener, for the two requests of the verifier (ADR-054). */
final class CoreChannel {

    private static final String PATH = "/service/v1/access-reviews";
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();

    record Review(UUID operation, String source, String clusterUid, ClusterReviewer.Account account, List<AccessQuestion> questions) {
    }

    record Answered(Answer answer, int times) {
    }

    private final BoundedHttps http;

    CoreChannel(BoundedHttps http) {
        this.http = http;
    }

    List<Review> pending() throws IOException {
        BoundedHttps.Answer answer = http.send("GET", PATH, null, null);
        if (answer.status() != 200) {
            throw new IOException("status " + answer.status());
        }
        try {
            JsonNode reviews = JSON.readTree(answer.body()).path("reviews");
            if (!reviews.isArray()) {
                throw new IOException("no reviews");
            }
            List<Review> out = new ArrayList<>();
            for (JsonNode r : reviews.values()) {
                List<AccessQuestion> questions = new ArrayList<>();
                for (JsonNode q : r.path("questions").values()) {
                    questions.add(new AccessQuestion(text(q, "apiGroup"), text(q, "resource"), text(q, "subresource"), text(q, "verb"),
                            text(q, "name")));
                }
                out.add(new Review(UUID.fromString(text(r, "operationId")), text(r, "source"), text(r, "clusterUid"),
                        new ClusterReviewer.Account(text(r, "namespace"), text(r, "serviceAccountNamespace"), text(r, "serviceAccountName")),
                        List.copyOf(questions)));
            }
            return out;
        } catch (JacksonException | IllegalArgumentException e) {
            throw new IOException("not readable");
        }
    }

    void answer(UUID operation, List<Answered> answers, Instant askedAt, Instant finishedAt) throws IOException {
        BoundedHttps.Answer answer = http.send("PUT", PATH + "/" + operation, JSON.writeValueAsString(Map.of("askedAt", askedAt.toString(),
                "finishedAt", finishedAt.toString(), "answers",
                answers.stream().map(a -> Map.of("answer", a.answer().name(), "times", a.times())).toList())), null);
        if (answer.status() != 204) {
            throw new IOException("status " + answer.status());
        }
    }

    private static String text(JsonNode object, String name) throws IOException {
        if (!object.path(name).isString()) {
            throw new IOException("without " + name);
        }
        return object.path(name).asString();
    }
}
