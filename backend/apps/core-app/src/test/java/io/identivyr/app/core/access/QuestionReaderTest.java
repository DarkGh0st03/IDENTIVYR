package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.access.kubernetes.KubernetesRequest;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Reading {@code access-question/1}: everything that is not exactly a question is refused (M2-11, gate 6). */
class QuestionReaderTest {

    static final String GET_PODS = """
            {"format":"access-question/1","domain":"kubernetes-rbac","source":"k8s-a","subject":{"kind":"user","name":"alice"},
             "request":{"verb":"get","apiGroup":"","resource":"pods","namespace":"a"}}""";
    private static final QuestionReader READER = new QuestionReader(List.of(new KubernetesDomain(), new PostgresqlDomain(), new DirectoryDomain()));

    static AccessQuestion read(String json) {
        return READER.read(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String refused(String json) {
        AccessRefusal e = catchThrowableOfType(AccessRefusal.class, () -> read(json));
        assertThat(e).as(json).isNotNull();
        return e.kind() + " " + e.code();
    }

    @Test
    @DisplayName("A question is normalised: every field present, groups sorted and once, and the digest follows the meaning")
    void normalised() {
        AccessQuestion q = read(GET_PODS);
        assertThat(q.normalised().keySet()).containsExactly("format", "domain", "source", "subject", "request", "hypotheses");
        assertThat(((Map<?, ?>) q.normalised().get("request")).keySet().stream().map(String::valueOf).toList())
                .containsExactly("verb", "apiGroup", "resource", "subresource", "namespace", "name", "url");
        assertThat(q.digest()).matches("[0-9a-f]{64}");
        assertThat(read(GET_PODS.replace("\"namespace\":\"a\"", "\"namespace\":\"a\",\"name\":null,\"url\":null")).digest()).isEqualTo(q.digest());

        AccessQuestion groups = read(hypotheses("[\"b\",\"a\",\"b\"]"));
        assertThat(groups.digest()).isEqualTo(read(hypotheses("[\"a\",\"b\"]")).digest());
        assertThat(List.of(q.digest(), groups.digest(), read(hypotheses("[]")).digest(), read(GET_PODS.replace("alice", "bob")).digest(),
                read(GET_PODS.replace("k8s-a", "k8s-b")).digest())).doesNotHaveDuplicates();
        assertThat(read(hypotheses("null")).digest()).as("not declared").isEqualTo(q.digest());
    }

    private static String hypotheses(String groups) {
        return GET_PODS.replace("\"subject\"", "\"hypotheses\":{\"declaredGroups\":" + groups + "},\"subject\"");
    }

    @Test
    @DisplayName("Every verb that the capabilities name is accepted")
    void capabilitiesTellTheTruth() {
        KubernetesDomain.RESOURCE_VERBS.forEach(v -> KubernetesRequest.resource(v, "apps", "deployments", null, "a", null));
        KubernetesDomain.URL_VERBS.forEach(v -> KubernetesRequest.url(v, "/healthz"));
        assertThat(read(GET_PODS.replace("\"verb\":\"get\"", "\"verb\":\"proxy\""))).isNotNull();
    }

    static final String SELECT = """
            {"format":"access-question/1","domain":"postgresql-privileges","source":"pg-a","subject":{"kind":"role","nativeId":"16390"},
             "request":{"privilege":"SELECT","type":"pg.relation","nativeId":"schema:app.s/5.17000"}}""";

    @Test
    @DisplayName("PostgreSQL: every privilege of the capabilities can be asked, for its own type of object only")
    void postgresqlPrivileges() {
        Map<String, String> objects = Map.of("pg.role", "16391", "pg.database", "5", "pg.schema", "database:app/5.16999",
                "pg.relation", "schema:app.s/5.17000", "pg.column", "schema:app.s/5.17000/2");
        assertThat(PostgresqlDomain.PRIVILEGES.keySet()).isEqualTo(objects.keySet());
        // Written out: a privilege that the capabilities forget must be found here.
        List<String> all = List.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN", "USAGE", "CREATE",
                "CONNECT", "TEMPORARY", "MEMBER", "SET");
        objects.forEach((type, id) -> all.forEach(p -> {
            String q = SELECT.replace("SELECT", p).replace("pg.relation", type).replace("schema:app.s/5.17000", id);
            if (PostgresqlDomain.PRIVILEGES.get(type).contains(p)) {
                assertThat(read(q).normalised().keySet()).containsExactly("format", "domain", "source", "subject", "request", "hypotheses");
            } else {
                assertThat(refused(q)).isEqualTo("QUESTION invalid-question");
            }
        }));
        assertThat(read(SELECT.replace("\"subject\"", "\"hypotheses\":{},\"subject\"")).digest()).isEqualTo(read(SELECT).digest());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        "\"role\"      | \"person\"          | person-not-supported",
        "\"role\"      | \"user\"            | invalid-question",
        "\"16390\"     | \"alice\"           | invalid-question",
        "\"16390\"     | \"PUBLIC\"          | invalid-question",
        "\"16390\"     | null                | invalid-question",
        "\"16390\"     | 16390               | invalid-question",
        "SELECT        | select              | invalid-question",
        "SELECT        | SELECT, INSERT      | invalid-question",
        "SELECT        | ALL PRIVILEGES      | invalid-question",
        "pg.relation   | k8s.role            | invalid-question",
        "schema:app.s/ | ``                  | invalid-question",
        "5.17000       | 5.17000/1601        | invalid-question",
        "\"subject\"   | \"hypotheses\":{\"declaredGroups\":[]},\"subject\" | unknown-field",
        "\"privilege\" | \"asOf\":\"2020-01-01T00:00:00Z\",\"privilege\"  | unknown-field",
        "\"kind\"      | \"name\":\"alice\",\"kind\"                       | unknown-field"})
    void notAPossiblePostgresqlQuestion(String from, String to, String code) {
        String changed = SELECT.replace(from, to);
        assertThat(changed).isNotEqualTo(SELECT);
        assertThat(refused(changed)).isEqualTo("QUESTION " + code);
    }

    private static final String ANN = "11111111-aaaa-4aaa-8aaa-000000000001";
    private static final String TEAM = "11111111-aaaa-4aaa-8aaa-000000000002";
    static final String MEMBER = """
            {"format":"access-question/1","domain":"active-directory-membership","source":"ad-a",
             "subject":{"kind":"account","type":"ad.user","nativeId":"%s"},
             "request":{"action":"member","type":"ad.group","nativeId":"%s"}}""".formatted(ANN, TEAM);
    private static final String PERSON = "\"subject\":{\"kind\":\"person\",\"identityId\":\"idv-identity:v1:abcdefghijklmnopqrstuvwxyz234567\"}";

    private static String about(String subject) {
        return MEMBER.replaceAll("\"subject\":\\{[^}]*}", subject);
    }

    @Test
    @DisplayName("Active Directory: every account type of the capabilities can be asked about, and a person by identityId")
    void directoryMembership() {
        for (String type : DirectoryDomain.ACCOUNT_TYPES) {
            assertThat(read(MEMBER.replace("ad.user", type)).aboutPerson()).isFalse();
        }
        assertThat(DirectoryDomain.ACCOUNT_TYPES).containsExactly("ad.user", "ad.computer", "ad.group", "ad.foreign-security-principal", "ad.contact");
        AccessQuestion person = read(about(PERSON));
        assertThat(person.aboutPerson()).isTrue();
        assertThat(person.normalised().get("subject").toString()).isEqualTo("{kind=person, identityId=idv-identity:v1:abcdefghijklmnopqrstuvwxyz234567}");
        assertThat(person.digest()).isNotEqualTo(read(MEMBER).digest());
        assertThat(refused(about(PERSON.replace("idv-identity:v1:", "")))).isEqualTo("QUESTION invalid-question");
        assertThat(refused(about("\"subject\":{\"kind\":\"person\"}"))).isEqualTo("QUESTION invalid-question");
        assertThat(refused(about(PERSON.replace("\"kind\"", "\"name\":\"ann\",\"kind\"")))).isEqualTo("QUESTION unknown-field");
        assertThat(refused(about(PERSON).replace(TEAM, "team"))).isEqualTo("QUESTION invalid-question");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        "\"account\"   | \"user\"     | invalid-question",
        "\"account\"   | null         | invalid-question",
        "ad.user       | ad.organizational-unit | invalid-question",
        "\"ad.user\"   | null         | invalid-question",
        "11111111-aaaa-4aaa-8aaa-000000000001 | 11111111-AAAA-4AAA-8AAA-000000000001 | invalid-question",
        "\"11111111-aaaa-4aaa-8aaa-000000000001\" | null | invalid-question",
        "\"11111111-aaaa-4aaa-8aaa-000000000002\" | null | invalid-question",
        "\"member\"    | \"owner\"    | invalid-question",
        "ad.group      | ad.user      | invalid-question",
        "\"kind\"      | \"name\":\"ann\",\"kind\" | unknown-field",
        "\"action\"    | \"asOf\":\"2020-01-01T00:00:00Z\",\"action\" | unknown-field",
        "\"subject\"   | \"hypotheses\":{\"declaredGroups\":[]},\"subject\" | unknown-field"})
    void notAPossibleDirectoryQuestion(String from, String to, String code) {
        String changed = MEMBER.replace(from, to);
        assertThat(changed).isNotEqualTo(MEMBER);
        assertThat(refused(changed)).isEqualTo("QUESTION " + code);
    }

    @Test
    @DisplayName("What the evaluators would reject later is refused while the question is read, and no refusal repeats what was sent")
    void refusedWhileReading() {
        for (String name : List.of("system:serviceaccount:", "system:serviceaccount:canary", "system:serviceaccount:canary:", "system:serviceaccount::canary",
                "system:serviceaccount:a:b:canary")) {
            assertThat(why(GET_PODS.replace("alice", name))).as(name).doesNotContain("canary");
        }
        assertThat(read(GET_PODS.replace("alice", "system:serviceaccount:a:builder"))).isNotNull();
        assertThat(why(SELECT.replace("pg.relation", "canary"))).doesNotContain("canary");
        assertThat(why(SELECT.replace("SELECT", "canary"))).doesNotContain("canary");
        assertThat(why(SELECT.replace("5.17000", "canary"))).doesNotContain("canary");
        assertThat(why(GET_PODS.replace("\"pods\"", "\"canary\""))).doesNotContain("canary");
        assertThat(why(MEMBER.replace("ad.user", "canary"))).doesNotContain("canary");
        assertThat(why(MEMBER.replace(TEAM, "canary"))).doesNotContain("canary");
    }

    private static String why(String json) {
        AccessRefusal e = catchThrowableOfType(AccessRefusal.class, () -> read(json));
        assertThat(e).as(json).isNotNull();
        assertThat(e.code()).isEqualTo("invalid-question");
        return e.getMessage();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        "``                                            | MALFORMED not-json",
        "null                                          | MALFORMED not-json",
        "[]                                            | MALFORMED not-json",
        "\"x\"                                         | MALFORMED not-json",
        "{\"format\":                                  | MALFORMED not-json",
        "{\"format\":\"access-question/1\",\"format\":\"access-question/1\"} | MALFORMED not-json",
        "{} {}                                         | MALFORMED not-json",
        "{\"source\":[[[[[[[[[[1]]]]]]]]]]}            | MALFORMED not-json",
        "{}                                            | QUESTION unknown-format",
        "{\"format\":\"access-question/2\"}            | QUESTION unknown-format",
        "{\"format\":\"access-question/1\"}            | QUESTION unknown-domain",
        "{\"format\":\"access-question/1\",\"domain\":7} | QUESTION invalid-question"})
    void notAQuestion(String body, String expected) {
        assertThat(refused(body)).isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
        // A time of the client is refused wherever it is (M2-R-36).
        "\"source\"          | \"evaluatedAt\":\"2020-01-01T00:00:00Z\",\"source\" | unknown-field",
        "\"verb\"            | \"at\":\"2020-01-01T00:00:00Z\",\"verb\"  | unknown-field",
        "\"kind\"            | \"displayName\":\"Alice\",\"kind\"        | unknown-field",
        "kubernetes-rbac     | postgresql                                | unknown-domain",
        "k8s-a               | K8S_A                                     | invalid-question",
        "\"k8s-a\"           | null                                      | invalid-question",
        "\"k8s-a\"           | [\"k8s-a\"]                               | invalid-question",
        "\"user\"            | \"person\"                                | person-not-supported",
        "\"user\"            | \"group\"                                 | invalid-question",
        "\"alice\"           | \"\"                                      | invalid-question",
        "\"alice\"           | \"  \"                                    | invalid-question",
        "\"alice\"           | null                                      | invalid-question",
        "\"alice\"           | 7                                         | invalid-question",
        "alice               | a\\u0000b                                 | invalid-question",
        "alice               | a\\nb                                     | invalid-question",
        "alice               | \\ud800                                   | invalid-question",
        "\"get\"             | \"*\"                                     | invalid-question",
        "\"get\"             | \"GET\"                                   | invalid-question",
        "\"get\"             | \"post\"                                  | invalid-question",
        "\"get\"             | null                                      | invalid-question",
        "\"apiGroup\":\"\",  | ``                                        | invalid-question",
        "\"pods\"            | \"pods/log\"                              | invalid-question",
        "\"pods\"            | \"nodes\"                                 | invalid-question",
        "\"namespace\":\"a\" | \"url\":\"/healthz\"                      | invalid-question"})
    void notAPossibleQuestion(String from, String to, String code) {
        String changed = GET_PODS.replace(from, to);
        assertThat(changed).isNotEqualTo(GET_PODS);
        assertThat(refused(changed)).isEqualTo("QUESTION " + code);
    }

    @Test
    @DisplayName("Groups and sizes are bounded, and a refusal does not repeat what was sent")
    void bounds() {
        for (String groups : List.of("\"ops\"", "{}", "[\"\"]", "[null]", "[1]", "[[\"a\"]]", "[\"a\\u0007\"]",
                "[" + "\"g\",".repeat(200) + "\"g\"]")) {
            assertThat(refused(hypotheses(groups))).isEqualTo("QUESTION invalid-question");
        }
        assertThat(refused(GET_PODS.replace("alice", "a".repeat(1025)))).isEqualTo("QUESTION invalid-question");
        assertThat(read(GET_PODS.replace("alice", "a".repeat(1024)))).isNotNull();
        assertThat(read(GET_PODS + " ".repeat(QuestionReader.MAX_BYTES - GET_PODS.length()))).isNotNull();
        assertThat(refused(GET_PODS + " ".repeat(QuestionReader.MAX_BYTES - GET_PODS.length() + 1))).isEqualTo("TOO_LARGE question-too-large");
        for (String hostile : List.of(GET_PODS.replace("\"verb\"", "\"zz-secret\":1,\"verb\""), GET_PODS.replace("\"get\"", "\"ZZ-SECRET\""),
                GET_PODS.replace("\"alice\"", "\"zz-secret"))) {
            AccessRefusal e = catchThrowableOfType(AccessRefusal.class, () -> read(hostile));
            assertThat(e.getMessage()).doesNotContainIgnoringCase("zz-secret");
            assertThat(e.getCause()).isNull();
        }
    }
}
