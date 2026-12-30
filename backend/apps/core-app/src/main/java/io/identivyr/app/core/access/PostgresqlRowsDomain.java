package io.identivyr.app.core.access;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.EntityRef;
import io.identivyr.access.postgresql.LoginAssumption;
import io.identivyr.access.postgresql.LoginEvaluator;
import io.identivyr.access.postgresql.RowAccess;
import io.identivyr.access.postgresql.RowPrivilegesEvaluator;
import io.identivyr.access.postgresql.RowRequest;
import io.identivyr.access.postgresql.RowRequest.Command;
import io.identivyr.access.postgresql.RowSecurityEvaluator;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import tools.jackson.databind.JsonNode;

/**
 * "Can this role, logged in as itself, do this to the rows of this relation?" (M2-7, ADR-049 §10 to §12; FR-046). Its answer has another form than that
 * of the other domains, {@code row-access-evaluation/1}: three layers and their composition.
 */
final class PostgresqlRowsDomain implements AccessDomain {

    static final String NAME = "postgresql-rows";
    static final String RELATION = "pg.relation";
    static final List<String> COMMANDS = Arrays.stream(Command.values()).map(Enum::name).toList();
    static final List<String> LOGINS = Arrays.stream(LoginAssumption.values()).map(LoginAssumption::value).toList();

    /** The first is the only one by which a decided outcome can be wrong and not only narrow. */
    static final List<String> LIMITS = List.of(
            "the settings of a role or a database are not observed (ALTER ROLE ... SET role, default_transaction_read_only), nor whether the server is in "
                    + "recovery: where there is one of these, CONFIRMED can be wrong",
            "nothing observed says that a login succeeds: CONFIRMED rests on the assumption that the question makes about it, so it is never definitive; "
                    + "that no limit of connections above 0 is reached is part of the assumption",
            "a role that would be refused, but can switch to one that would not, gives UNKNOWN: its session could begin as the other. A DENIED still does not "
                    + "say that the data is out of reach: the reasons of the layers name the roles to take that are known, and an owner that can change row security",
            "a policy that applies gives UNKNOWN, whatever its expression is: no expression is observed or evaluated",
            "views, materialized views and foreign tables give UNKNOWN: their rows are, or can be, those of other relations",
            "privileges on single columns only give UNKNOWN: the columns of a relation are not observed",
            "the statements are the plainest: SELECT *, an INSERT or UPDATE of any column, an UPDATE or DELETE without WHERE or RETURNING, which would "
                    + "need SELECT as well",
            "constraints, triggers, rules and login event triggers are taken not to interfere",
            "a partition is judged by its own row security, not by that of its parent",
            "POTENTIAL is not evaluated, nor who can reach the rows",
            "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known; system catalogs are not evaluated");

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public String connectorType() {
        return "postgresql";
    }

    @Override
    public List<String> limits() {
        return LIMITS;
    }

    @Override
    public Map<String, Object> capabilities() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("domain", name());
        out.put("evaluationFormat", AccessDocuments.ROW_EVALUATION);
        out.put("layers", List.of("L1", "L2", "L3"));
        out.put("evaluators", List.of(evaluator("L1", RowPrivilegesEvaluator.NAME), evaluator("L2", RowSecurityEvaluator.NAME), evaluator("L3", LoginEvaluator.NAME)));
        out.put("questions", List.of("forward"));
        out.put("outcomes", List.of("CONFIRMED", "DENIED", "UNKNOWN"));
        Map<String, Object> subjects = new LinkedHashMap<>();
        subjects.put("kinds", List.of("role"));
        subjects.put("person", "not-supported");
        out.put("subjects", subjects);
        out.put("actions", Map.of(RELATION, COMMANDS));
        out.put("hypotheses", List.of("login"));
        out.put("hypothesisValues", Map.of("login", LOGINS));
        out.put("assumptions", new TreeMap<>(RowAccess.DOMAIN));
        out.put("unmodelledPaths", List.of("role-and-database-settings", "policy-expressions", "views", "security-definer-functions", "triggers",
                "server-programs-and-files", "createrole"));
        out.put("limits", limits());
        return out;
    }

    private static Map<String, Object> evaluator(String layer, String name) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("layer", layer);
        out.put("evaluator", name);
        out.put("evaluatorVersion", RowAccess.VERSION);
        return out;
    }

    @Override
    public AccessQuestion read(String source, JsonNode question) {
        String role = PostgresqlDomain.role(question);
        Map<String, Object> request = request(question);
        LoginAssumption login = login(question);
        AccessQuery query;
        try {
            query = new AccessQuery(new Subject(new EntityRef(source, "pg.role", role)), new Action((String) request.get("command")),
                    new Resource(new EntityRef(source, RELATION, (String) request.get("nativeId"))));
            RowRequest.of(query);
        } catch (IllegalArgumentException e) {
            throw AccessRefusal.question("invalid-question", e.getMessage());
        }
        Map<String, Object> supposed = new LinkedHashMap<>();
        supposed.put("login", login == null ? null : login.value());
        Map<String, Object> normalised = new LinkedHashMap<>();
        normalised.put("format", QuestionReader.FORMAT);
        normalised.put("domain", name());
        normalised.put("source", source);
        normalised.put("subject", PostgresqlDomain.subject(role));
        normalised.put("request", request);
        normalised.put("hypotheses", supposed);
        return new AccessQuestion(this, source, connectorType(), Optional.empty(), normalised, (loaded, work) ->
                RowAnswer.of(RowAccess.evaluate(query, PostgresqlDomain.facts(loaded, source), loaded.context(), login, work)));
    }

    @Override
    public InverseQuestion readInverse(String source, JsonNode question) {
        throw AccessRefusal.question("inverse-not-supported", "who can reach the rows of a relation is not evaluated: ask about one role, or in the domain "
                + "postgresql-privileges who has a privilege on the relation");
    }

    private static Map<String, Object> request(JsonNode question) {
        JsonNode asked = QuestionReader.object(question, "request", true);
        QuestionReader.only(asked, "a request", Set.of("command", "type", "nativeId"));
        Map<String, Object> request = new LinkedHashMap<>();
        List.of("command", "type", "nativeId").forEach(f -> request.put(f, QuestionReader.text(asked, f)));
        // Both are refused here, because the messages of the evaluator repeat what was sent or name a privilege that was not asked about.
        if (!COMMANDS.contains((String) request.get("command"))) {
            throw AccessRefusal.question("invalid-question", "the command is one of " + String.join(", ", COMMANDS));
        }
        if (!RELATION.equals(request.get("type"))) {
            throw AccessRefusal.question("invalid-question", "only an object of type " + RELATION + " has rows");
        }
        return request;
    }

    /** {@code null} if nothing is supposed about the login. */
    private static LoginAssumption login(JsonNode question) {
        JsonNode hypotheses = QuestionReader.object(question, "hypotheses", false);
        if (hypotheses == null) {
            return null;
        }
        QuestionReader.only(hypotheses, "the hypotheses", Set.of("login"));
        String login = QuestionReader.text(hypotheses, "login");
        if (login == null) {
            return null;
        }
        return Arrays.stream(LoginAssumption.values()).filter(a -> a.value().equals(login)).findFirst()
                .orElseThrow(() -> AccessRefusal.question("invalid-question", "what is supposed about the login is one of " + String.join(", ", LOGINS)));
    }
}
