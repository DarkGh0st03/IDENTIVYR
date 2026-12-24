package io.identivyr.app.accessverifier;

import io.identivyr.remediation.AccessQuestion;
import io.identivyr.remediation.RolePermissions.Answer;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * One cluster, asked one thing: whether a ServiceAccount may do something, with {@code SubjectAccessReview}. It is the only
 * request this program can make to a cluster, and creating those reviews is the only permission its identity has there; a
 * review is answered and not stored, so nothing in the cluster changes.
 */
final class ClusterReviewer {

    private static final String PATH = "/apis/authorization.k8s.io/v1/subjectaccessreviews";
    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();

    /** A ServiceAccount in the namespace where its access is in question. */
    record Account(String namespace, String accountNamespace, String accountName) {
    }

    private final BoundedHttps http;
    private final String authorization;

    ClusterReviewer(BoundedHttps http, String token) {
        if (token.isEmpty() || token.length() > 8192 || !token.chars().allMatch(c -> c > 0x20 && c < 0x7f)) {
            throw new IllegalArgumentException("the service-account token is empty or malformed");
        }
        this.http = http;
        this.authorization = "Bearer " + token;
    }

    /**
     * What the cluster's own authorizer says, with the user name and the groups that Kubernetes gives to that ServiceAccount.
     *
     * @return {@link Answer#UNKNOWN} if the cluster answered but could not evaluate everything and did not find a "yes"
     * @throws IOException if there was no usable answer: the question is still to be asked
     */
    Answer ask(Account account, AccessQuestion question) throws IOException {
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put("namespace", account.namespace());
        attributes.put("group", question.apiGroup());
        attributes.put("resource", question.resource());
        attributes.put("subresource", question.subresource());
        attributes.put("verb", question.verb());
        attributes.put("name", question.name());
        BoundedHttps.Answer answer = http.send("POST", PATH, JSON.writeValueAsString(Map.of("apiVersion", "authorization.k8s.io/v1",
                "kind", "SubjectAccessReview", "spec", Map.of(
                        "user", "system:serviceaccount:" + account.accountNamespace() + ":" + account.accountName(),
                        "groups", List.of("system:serviceaccounts", "system:serviceaccounts:" + account.accountNamespace(), "system:authenticated"),
                        "resourceAttributes", attributes))), authorization);
        if (answer.status() != 201) {
            throw new IOException("status " + answer.status());
        }
        try {
            JsonNode body = JSON.readTree(answer.body());
            JsonNode allowed = body.path("status").path("allowed");
            JsonNode error = body.path("status").path("evaluationError");
            if (!"SubjectAccessReview".equals(body.path("kind").asString("")) || !allowed.isBoolean()) {
                throw new IOException("not a review");
            }
            if (allowed.asBoolean()) {
                return Answer.ALLOWED;
            }
            return error.isMissingNode() || error.isString() && error.asString().isEmpty() ? Answer.DENIED : Answer.UNKNOWN;
        } catch (JacksonException e) {
            throw new IOException("not readable");
        }
    }
}
