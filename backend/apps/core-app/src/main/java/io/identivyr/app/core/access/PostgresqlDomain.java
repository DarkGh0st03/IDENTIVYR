package io.identivyr.app.core.access;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Work;
import io.identivyr.access.inverse.InverseEvaluator;
import io.identivyr.access.postgresql.PostgresqlEvaluator;
import io.identivyr.access.postgresql.PostgresqlFacts;
import io.identivyr.access.postgresql.PostgresqlReach;
import io.identivyr.access.postgresql.PostgresqlRequest;
import io.identivyr.access.postgresql.PostgresqlStepChains;
import io.identivyr.access.postgresql.PostgresqlSubjects;
import io.identivyr.access.postgresql.potential.PostgresqlPotentialEvaluator;
import io.identivyr.app.core.access.AccessQuestion.Answer;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import java.util.stream.Stream;
import tools.jackson.databind.JsonNode;

/**
 * "Does this role hold this privilege on this object, or could it by one step of its own?", asked to the evaluator of potential access
 * (M2-10, ADR-055 part B). "Who holds it?" is asked to that of the direct access (M2-6, ADR-049).
 */
final class PostgresqlDomain implements AccessDomain {

    /** The privileges that can be asked about, by the type of the object. The kind of a relation can exclude some: that is an UNKNOWN. */
    static final Map<String, List<String>> PRIVILEGES = privileges();
    private static final String WITHOUT_STEPS = "the role is taken as it is, without SET ROLE; a DENIED says when a switch would lead to the privilege";
    /** What an answer about the direct access does not cover, whatever it is (ADR-049 §1, §4 and §6). */
    private static final List<String> DIRECT_LIMITS = List.of(
            "layer L1 only: one privilege on one object, not whether the role can log in, connect or read any row",
            "USAGE on the schema and CONNECT on the database are separate questions: a privilege on a table alone does not make it readable",
            "row security is not evaluated",
            WITHOUT_STEPS,
            "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
            "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
            "system catalogs are not evaluated",
            "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary");

    /** The same for a forward answer, which looks for one step. */
    static final List<String> LIMITS = Stream.concat(DIRECT_LIMITS.stream().filter(l -> !l.equals(WITHOUT_STEPS)), Stream.of(
            "another role is looked at in one step only, which gives POTENTIAL: SET ROLE to a role that has the privilege, or the grant to itself of "
                    + "one that it administers; other ways and longer chains are not evaluated, and a DENIED names them",
            POTENTIAL)).toList();
    static final List<String> STEPS = List.of("set-role", "admin-self-grant");

    /** What a list of what a role has does not cover, whatever it holds. */
    static final List<String> REACH_LIMITS = Stream.concat(Stream.of(
            "direct access only: what the role could have after SET ROLE, or after granting itself something, is not in the lines; otherRoles names the "
                    + "roles that it can switch to",
            "for each privilege one way is given, the best: taking it away can leave another; what a rule gives in everywhere is not repeated in the "
                    + "lines, and otherwise counts the objects on which it is held without the rule too",
            "an owner can grant itself again what it took away: ownedAs says so, whatever the privileges are",
            "privileges on databases, schemas, relations and columns: functions, types, languages, tablespaces, parameters, large "
                    + "objects and foreign servers are not observed",
            "the columns of a sequence are not observed: a privilege granted on one of them, such as SELECT on last_value, lets the role read the "
                    + "sequence and is not in the list, also where the list is complete",
            "what is not listed is not held only where the partition says nothing against it",
            "complete is about the evidence for direct privileges within the boundary that was asked about, and about nothing else"),
            DIRECT_LIMITS.stream().filter(l -> !l.equals(WITHOUT_STEPS) && !l.startsWith("layer L1"))).toList();

    /** What a list of chains does not cover, whatever it holds. */
    static final List<String> STEPS_LIMITS = List.of(
            "every line is POTENTIAL: the memberships allow the steps, nobody tried them, and the residualConditions of each one of a chain are open",
            "a line says which role one could become, not what that role has: ask what it reaches",
            "ofTheSession names what one does not gain by becoming a role: the server asks it of the role that opened the session",
            "nobody is looked for beyond a superuser, which already is whoever it wants",
            "one chain is given to each role, the shortest: taking away one of its steps can leave another chain",
            "only two steps are followed; notSought names other ways to another role, and complete says nothing about them",
            "steps to another system are not evaluated",
            "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known");

    /** Of the direct access: the only one an inverse question asks. */
    private final PostgresqlEvaluator direct = new PostgresqlEvaluator();
    private final PostgresqlPotentialEvaluator evaluator = new PostgresqlPotentialEvaluator();

    private final PostgresqlReach reach = new PostgresqlReach();
    private final PostgresqlStepChains chains = new PostgresqlStepChains();

    private static Map<String, List<String>> privileges() {
        Map<String, List<String>> out = new LinkedHashMap<>();
        out.put("pg.role", List.of("MEMBER", "USAGE", "SET"));
        out.put("pg.database", List.of("CREATE", "CONNECT", "TEMPORARY"));
        out.put("pg.schema", List.of("CREATE", "USAGE"));
        out.put("pg.relation", List.of("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN", "USAGE"));
        out.put("pg.column", List.of("SELECT", "INSERT", "UPDATE", "REFERENCES"));
        return out;
    }

    @Override
    public String name() {
        return PostgresqlEvaluator.NAME;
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
    public List<String> inverseLimits() {
        return AccessDomain.withoutSteps(DIRECT_LIMITS);
    }

    @Override
    public Map<String, Object> capabilities() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("domain", name());
        out.put("evaluator", PostgresqlPotentialEvaluator.NAME);
        out.put("evaluatorVersion", PostgresqlPotentialEvaluator.VERSION);
        out.put("inverseEvaluator", PostgresqlEvaluator.NAME);
        out.put("inverseEvaluatorVersion", PostgresqlEvaluator.VERSION);
        out.put("layer", evaluator.layer().name());
        out.put("questions", List.of("forward", "inverse"));
        out.put("outcomes", List.of("CONFIRMED", "DENIED", "POTENTIAL", "UNKNOWN"));
        out.put("inverseOutcomes", List.of("CONFIRMED", "DENIED", "UNKNOWN"));
        out.put("steps", STEPS);
        Map<String, Object> subjects = new LinkedHashMap<>();
        subjects.put("kinds", List.of("role"));
        subjects.put("person", "not-supported");
        out.put("subjects", subjects);
        out.put("actions", PRIVILEGES);
        out.put("hypotheses", List.of());
        out.put("assumptions", new TreeMap<>(PostgresqlEvaluator.DOMAIN));
        out.put("unmodelledPaths", List.of("views", "security-definer-functions", "triggers", "row-security", "server-programs-and-files",
                "createrole"));
        out.put("limits", limits());
        return out;
    }

    /** The OID of the role a question is about, not yet checked. */
    static String role(JsonNode question) {
        JsonNode subject = QuestionReader.object(question, "subject", true);
        String kind = QuestionReader.text(subject, "kind");
        if ("person".equals(kind)) {
            throw AccessRefusal.question("person-not-supported", "nothing observed links a person to a PostgreSQL role: ask about the role");
        }
        if (!"role".equals(kind)) {
            throw AccessRefusal.question("invalid-question", "the kind of a subject is role");
        }
        QuestionReader.only(subject, "a subject", Set.of("kind", "nativeId"));
        return QuestionReader.text(subject, "nativeId");
    }

    static Map<String, Object> subject(String role) {
        Map<String, Object> who = new LinkedHashMap<>();
        who.put("kind", "role");
        who.put("nativeId", role);
        return who;
    }

    static PostgresqlFacts facts(Loaded loaded, String source) {
        return facts(loaded.sources().get(source));
    }

    /** What the evaluators of a database read: every type, because any reference to a role says that there is one. */
    static PostgresqlFacts facts(SourceFacts loaded) {
        SourceFacts s = loaded.whole();
        return new PostgresqlFacts(s.state(), s.objects(), s.relationships(), s.coverage());
    }

    @Override
    public AccessQuestion read(String source, JsonNode question) {
        String role = role(question);
        JsonNode hypotheses = QuestionReader.object(question, "hypotheses", false);
        if (hypotheses != null && !hypotheses.isEmpty()) {
            throw AccessRefusal.question("unknown-field", "a question of this domain has no hypotheses");
        }
        Map<String, Object> request = request(question);
        AccessQuery query = query(source, () -> new EntityRef(source, "pg.role", role), request);
        Map<String, Object> normalised = new LinkedHashMap<>();
        normalised.put("format", QuestionReader.FORMAT);
        normalised.put("domain", name());
        normalised.put("source", source);
        normalised.put("subject", subject(role));
        normalised.put("request", request);
        normalised.put("hypotheses", Map.of());
        return new AccessQuestion(this, source, connectorType(), Optional.empty(), normalised, (loaded, work) -> Answer.of(query, facts(loaded, source),
                evaluator, PostgresqlPotentialEvaluator.provenance(loaded.context(), source),
                direct, PostgresqlEvaluator.provenance(loaded.context(), source), work));
    }

    @Override
    public InverseQuestion readInverse(String source, JsonNode question) {
        Map<String, Object> request = request(question);
        AccessQuery query = query(source, () -> PostgresqlRequest.everybody(source), request);
        return InverseQuestion.of(this, source, Optional.empty(), request, (loaded, maxWork) -> {
            SourceFacts s = loaded.sources().get(source);
            return new InverseQuestion.Answer(new InverseEvaluator<>(direct, new PostgresqlSubjects(s.state(), loaded.context()),
                    InverseEvaluator.MAX_CANDIDATES, maxWork)
                    .whoCan(query.action(), query.resource(), facts(loaded, source)),
                    PostgresqlEvaluator.provenance(loaded.context(), source));
        });
    }

    @Override
    public boolean answersRoleReach() {
        return true;
    }

    @Override
    public ReachQuestion readReach(String source, JsonNode question) {
        EntityRef who = asked(source, question);
        String within = QuestionReader.text(question, "within");
        if (within != null && !PostgresqlReach.isBoundary(within)) {
            throw AccessRefusal.question("invalid-question", "within is the partition of a database, database:<name>, or of a schema, "
                    + "schema:<database>.<name>");
        }
        return ReachQuestion.of(this, source, Optional.empty(), subject(who.nativeId()), within, (loaded, maxWork) -> {
            SourceFacts s = loaded.sources().get(source);
            return new RoleReachAnswer(reach.of(who, within, s.objects(), s.relationships(), facts(loaded, source), loaded.context(), Work.atMost(maxWork)),
                    PostgresqlReach.provenance(loaded.context(), source));
        });
    }

    @Override
    public String longerThanOneAnswer() {
        return "the list is longer than one answer may be: ask within one database or one schema";
    }

    @Override
    public boolean answersSteps() {
        return true;
    }

    @Override
    public StepsQuestion readSteps(String source, JsonNode question) {
        EntityRef who = asked(source, question);
        return StepsQuestion.of(this, source, Optional.empty(), subject(who.nativeId()), (loaded, maxWork) -> new StepChainsAnswer.Postgresql(
                chains.of(who, facts(loaded, source), Work.atMost(maxWork)), PostgresqlStepChains.provenance(loaded.context(), source)));
    }

    /** The role that a list is about. */
    private static EntityRef asked(String source, JsonNode question) {
        String oid = role(question);
        EntityRef who = oid == null || oid.isEmpty() ? null : new EntityRef(source, "pg.role", oid);
        if (who == null || !PostgresqlReach.supports(who)) {
            throw AccessRefusal.question("invalid-question", "a role is named by its OID; PUBLIC is no role");
        }
        return who;
    }

    private static Map<String, Object> request(JsonNode question) {
        JsonNode asked = QuestionReader.object(question, "request", true);
        QuestionReader.only(asked, "a request", Set.of("privilege", "type", "nativeId"));
        Map<String, Object> request = new LinkedHashMap<>();
        List.of("privilege", "type", "nativeId").forEach(f -> request.put(f, QuestionReader.text(asked, f)));
        if (request.get("type") == null || !PRIVILEGES.containsKey((String) request.get("type"))) {
            // Refused here, because the evaluator's message repeats the type.
            throw AccessRefusal.question("invalid-question", "the type of an object is one of " + String.join(", ", PRIVILEGES.keySet()));
        }
        return request;
    }

    private static AccessQuery query(String source, Supplier<EntityRef> who, Map<String, Object> request) {
        try {
            AccessQuery query = new AccessQuery(new Subject(who.get()), new Action((String) request.get("privilege")),
                    new Resource(new EntityRef(source, (String) request.get("type"), (String) request.get("nativeId"))));
            PostgresqlRequest.of(query);
            return query;
        } catch (IllegalArgumentException e) {
            throw AccessRefusal.question("invalid-question", e.getMessage());
        }
    }
}
