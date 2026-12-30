package io.identivyr.app.core.projection;

import io.identivyr.app.core.CoreApplication;
import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.app.core.security.LocalIssuer;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.Facts;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObservationId;
import io.identivyr.observation.Partition;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RelationshipType;
import io.identivyr.observation.SourceLocator;
import io.identivyr.observation.SourceObjectRef;
import io.identivyr.observation.Uncertainty;
import io.identivyr.testsupport.api.JsonSchema;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.StreamSupport;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * FR-046, second half: the running core is asked over HTTP what {@code PostgresqlRowAnswers} has seen real servers do, and only the JSON that comes back is
 * judged. No evaluator is called here. Laboratory only.
 *
 * <p>An answer takes some 40 ms, because the core reads the source again for each, and a core evaluates one question at a time: so there are {@link #CORES}
 * of them, each with its own database, and not every question is asked. {@link #asked} says which.
 *
 * <p>Arguments: the samples, where the report goes, and how many samples of each server at most.
 */
public final class RowAnswersOverHttp {

    private static final int CORES = 3;
    /** For a deliberate fault: one wrong answer is enough. */
    private static final boolean STOP = "yes".equals(System.getenv("IDV_PG_STOP"));

    private static final String WITHOUT = "admitted-without-password";
    private static final String WITH = "admitted-with-password";
    private static final String NOTHING = "nothing";
    private static final Map<String, String> PRIVILEGE = Map.of("READ_ROWS", "SELECT", "INSERT_ROWS", "INSERT", "UPDATE_ROWS", "UPDATE", "DELETE_ROWS", "DELETE");
    private static final Set<String> ON_COLUMNS = Set.of("granted-on-columns", "columns-not-observed");
    private static final JsonMapper JSON = new JsonMapper();
    private static final JsonSchema SCHEMA = JsonSchema.load("row-access-evaluation-1.schema.json");

    private final Map<String, Long> counts = new TreeMap<>();
    private final List<String> wrong = new ArrayList<>();
    private volatile boolean seenWrong;
    /** What was asked and what was said, by sample. */
    private final Map<String, String> questions = new TreeMap<>();
    private final Map<String, String> answers = new TreeMap<>();
    private final LocalIssuer issuer = new LocalIssuer();

    private RowAnswersOverHttp() {
    }

    public static void main(String[] args) throws Exception {
        int most = Integer.parseInt(args[2]);
        Map<String, Integer> of = new HashMap<>();
        List<JsonNode> samples = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            JsonNode s = JSON.readTree(line);
            String source = s.get("source").asString();
            if (s.get("settings").asBoolean() || of.merge(source.substring(source.lastIndexOf('-')), 1, Integer::sum) <= most) {
                samples.add(s);
            }
        }
        RowAnswersOverHttp r = new RowAnswersOverHttp();
        try (ExecutorService each = Executors.newFixedThreadPool(CORES)) {
            List<Future<?>> all = new ArrayList<>();
            for (int i = 0; i < CORES; i++) {
                int mine = i;
                List<JsonNode> some = IntStream.range(0, samples.size()).filter(n -> n % CORES == mine).mapToObj(samples::get).toList();
                if (!some.isEmpty()) {
                    all.add(each.submit(() -> {
                        r.new Core().run(some);
                        return null;
                    }));
                }
            }
            for (Future<?> f : all) {
                f.get();
            }
        } catch (Exception e) {
            e.printStackTrace();
            System.exit(2); // without a report: some samples were not asked about
        }
        r.report(Path.of(args[1]));
        System.exit(r.wrong.isEmpty() ? 0 : 1);
    }

    /** One at a time: what they share, such as the logging, is set up by each of them. */
    private static synchronized ConfigurableApplicationContext start(Map<String, Object> properties) {
        return new SpringApplicationBuilder(CoreApplication.class)
                .initializers(c -> c.getEnvironment().getPropertySources().addFirst(new MapPropertySource("laboratory", properties))).run();
    }

    /** One running core with its database. */
    private final class Core {

        private final HttpClient http = HttpClient.newHttpClient();
        private int port;
        private JsonNode limits;
        private String token;
        private int used;

        private void run(List<JsonNode> samples) throws Exception {
            PlatformTestDatabase db = PlatformTestDatabase.dedicated();
            Map<String, Object> p = new HashMap<>(Map.of("server.port", "0", "identivyr.security.admin-oidc.issuer-uri", issuer.issuer(),
                    "identivyr.security.admin-oidc.jwk-set-uri", issuer.jwkSetUri(), "logging.level.root", "WARN"));
            db.register((name, value) -> p.put(name, value.get()));
            String client = "identivyr.observation-ingest.clients[0].";
            p.put(client + "identity", ProjectionLab.PEER);
            ProjectionLab lab = new ProjectionLab(db);
            for (int i = 0; i < samples.size(); i++) {
                JsonNode s = samples.get(i);
                String source = s.get("source").asString();
                List<Grant> grants = grants(s);
                lab.configure(source, source, "postgresql", s.get("identity").asString(), grants.toArray(Grant[]::new));
                String at = client + "connector-instances[" + i + "].";
                p.putAll(Map.of(at + "id", source, at + "source", source, at + "connector-type", "postgresql", at + "modes[0]", "FULL", at + "capabilities[0]", "FULL_DISCOVERY",
                        at + "source-identity", s.get("identity").asString()));
                for (int g = 0; g < grants.size(); g++) {
                    String in = at + "grants[" + g + "].";
                    p.put(in + "partitions[0]", grants.get(g).partitions().getFirst());
                    List<String> objects = grants.get(g).objectTypes();
                    List<String> relationships = grants.get(g).relationshipTypes();
                    IntStream.range(0, objects.size()).forEach(n -> p.put(in + "object-types[" + n + "]", objects.get(n)));
                    IntStream.range(0, relationships.size()).forEach(n -> p.put(in + "relationship-types[" + n + "]", relationships.get(n)));
                }
            }
            try (ConfigurableApplicationContext core = start(p)) {
                port = Integer.parseInt(core.getEnvironment().getProperty("local.server.port"));
                JsonNode domains = JSON.readTree(send("GET", "/api/v1/admin/access/capabilities", null).body()).get("domains");
                JsonNode rows = stream(domains).filter(d -> d.get("domain").asString().equals("postgresql-rows")).findFirst().orElseThrow();
                limits = rows.get("limits");
                long started = System.nanoTime();
                for (JsonNode s : samples) {
                    publish(lab, s);
                    List<String> said = new ArrayList<>();
                    for (JsonNode q : s.get("questions")) {
                        if (STOP && seenWrong) {
                            return;
                        }
                        for (String login : asked(q)) {
                            said.add(ask(s, q, login.equals(NOTHING) ? null : login));
                        }
                    }
                    say(s.get("source").asString(), said);
                    System.out.println(s.get("source").asString() + ": " + (System.nanoTime() - started) / 1_000_000_000 + " s");
                }
            }
        }

        private HttpResponse<String> send(String method, String path, String body) throws Exception {
            if (token == null || ++used % 200 == 0) {
                token = issuer.adminToken();
            }
            return http.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).timeout(Duration.ofSeconds(60)).header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + token)
                    .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        }

        /** @param login what the question supposes, or {@code null} for nothing */
        private String ask(JsonNode sample, JsonNode q, String login) throws Exception {
            ObjectNode question = JSON.createObjectNode().put("format", "access-question/1").put("domain", "postgresql-rows").put("source", sample.get("source").asString());
            question.putObject("subject").put("kind", "role").put("nativeId", q.get("role").asString());
            question.putObject("request").put("command", q.get("command").asString()).put("type", "pg.relation").put("nativeId", q.get("relation").asString());
            if (login != null) {
                question.putObject("hypotheses").put("login", login);
            }
            HttpResponse<String> response = send("POST", "/api/v1/admin/access/evaluations", question.toString());
            String name = sample.get("source").asString() + " " + q.get("what").asString() + " " + q.get("command").asString() + " " + login;
            count("questions");
            if (response.statusCode() != 200) {
                wrong("no answer", name + ": " + response.statusCode() + " " + response.body());
                return name + "\tno answer";
            }
            JsonNode a = JSON.readTree(response.body());
            List<String> found = new ArrayList<>();
            if (sample.get("settings").asBoolean()) {
                settings(sample, q, a, login, found);
            } else {
                judge(sample, q, a, login, found);
            }
            form(question, q, a, login, found);
            found.forEach(f -> wrong(f, name + ": " + f + "; " + said(a) + "; server " + q));
            return name + "\t" + said(a);
        }

        /** What is asked is what is answered, what was supposed is said, and the limits are there. */
        private void form(ObjectNode question, JsonNode q, JsonNode a, String login, List<String> found) {
            List<String> errors = SCHEMA.errors(a);
            if (!errors.isEmpty()) {
                found.add("not of the schema");
            }
            ObjectNode expected = question.deepCopy();
            if (login == null) {
                expected.putObject("hypotheses").putNull("login");
            }
            if (!a.get("question").equals(expected)) {
                found.add("another question");
            }
            if (!a.get("limits").equals(limits) || List.of("settings of a role", "CONFIRMED can be wrong", "assumption", "could begin as the other", "policy", "views", "single columns").stream()
                    .anyMatch(l -> stream(limits).noneMatch(x -> x.asString().contains(l)))) {
                found.add("a limit is missing");
            }
            for (JsonNode l : a.get("layers")) {
                JsonNode supposed = l.get("provenance").get("assumptions").get("postgresql-login");
                if (login == null ? supposed != null : supposed == null || !supposed.asString().equals(login)) {
                    found.add("not what the question supposes");
                    break;
                }
            }
            boolean condition = stream(a.get("conditionalOn")).anyMatch(c -> c.asString().equals("postgresql-login"));
            if (login == null && a.get("outcome").asString().equals("CONFIRMED")) {
                found.add("CONFIRMED, and nothing is supposed");
            }
            if (a.get("outcome").asString().equals("CONFIRMED") && (!condition || a.get("definitive").asBoolean())) {
                found.add("CONFIRMED without its condition");
            }
            // A schema that was not observed has no identifier in the answer, only its name.
            String schema = q.get("schema").asString();
            String usage = a.get("privileges").get(1).get("on").get("nativeId").asString();
            if (a.get("privileges").get(1).get("outcome").asString().equals("UNKNOWN") && usage.equals(schema.substring(0, schema.indexOf('/') + 1) + q.get("what").asString().split("[ .]")[2])) {
                schema = usage;
            }
            List<String> held = stream(a.get("privileges")).map(p -> p.get("privilege").asString() + " " + p.get("on").get("nativeId").asString()).toList();
            if (!held.equals(List.of("CONNECT " + q.get("database").asString(), "USAGE " + schema, PRIVILEGE.get(q.get("command").asString()) + " " + q.get("relation").asString()))) {
                found.add("not the three privileges");
            }
        }
    }

    /** By the names of the question, so that the same seed asks the same: all about tables that the discovery could reach, a fifth of these with nothing supposed, a sixth of the others. */
    private static List<String> asked(JsonNode q) {
        String what = q.get("what").asString() + " " + q.get("command").asString();
        int n = Math.floorMod(what.hashCode() * 31 >>> 4, 30);
        if (q.get("kind").asString().endsWith("table") && !q.get("kind").asString().equals("foreign-table") && q.get("covered").asBoolean()) {
            return n % 5 == 0 ? List.of(WITHOUT, WITH, NOTHING) : List.of(WITHOUT, WITH);
        }
        return n % 6 != 0 ? List.of() : List.of(List.of(WITHOUT, WITH, NOTHING).get(n / 6 % 3));
    }

    private synchronized void say(String sample, List<String> said) throws Exception {
        count("samples");
        questions.put(sample, digest(said.stream().map(s -> s.substring(0, s.indexOf('\t'))).toList()));
        answers.put(sample, digest(said));
    }

    private static String digest(List<String> lines) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(String.join("\n", lines).getBytes(StandardCharsets.UTF_8)));
    }

    // --- What was observed ----------------------------------------------------------------------------------------------

    private static java.util.stream.Stream<JsonNode> stream(JsonNode list) {
        return StreamSupport.stream(list.spliterator(), false);
    }

    private static List<Grant> grants(JsonNode s) {
        Map<String, List<List<String>>> types = new TreeMap<>();
        s.get("coverage").forEach(c -> types.computeIfAbsent(c.get(0).asString(), k -> List.of(new ArrayList<>(), new ArrayList<>()))
                .get(c.get(1).asString().equals("OBJECT") ? 0 : 1).add(c.get(2).asString()));
        return types.entrySet().stream().map(e -> ProjectionLab.grant(e.getKey(), e.getValue().get(0), e.getValue().get(1))).toList();
    }

    private static Set<Uncertainty> uncertain(JsonNode names) {
        return stream(names).map(n -> Uncertainty.valueOf(n.asString())).collect(Collectors.toSet());
    }

    private static void publish(ProjectionLab lab, JsonNode s) {
        String source = s.get("source").asString();
        lab.now = Instant.now().minusSeconds(30);
        ProjectionLab.Run run = lab.run(source);
        for (JsonNode o : s.get("objects")) {
            Map<String, String> facts = new LinkedHashMap<>();
            o.get(3).properties().forEach(e -> facts.put(e.getKey(), e.getValue().asString()));
            run.objects.add(new ObjectObservation(ObservationId.random(), SourceObjectRef.of(source, o.get(1).asString(), o.get(2).asString()), Facts.of(facts),
                    new SourceLocator("lab"), lab.now, uncertain(o.get(4)), new Partition(o.get(0).asString())));
        }
        for (JsonNode r : s.get("relationships")) {
            run.relationships.add(new RelationshipObservation(ObservationId.random(), new RelationshipType(r.get(1).asString()),
                    SourceObjectRef.of(source, r.get(2).asString(), r.get(3).asString()), SourceObjectRef.of(source, r.get(4).asString(), r.get(5).asString()),
                    new SourceLocator("lab"), lab.now, uncertain(r.get(6)), new Partition(r.get(0).asString())));
        }
        for (JsonNode c : s.get("coverage")) {
            run.status(c.get(0).asString(), c.get(2).asString(), CoverageStatus.valueOf(c.get(3).asString()))
                    .consistency(c.get(0).asString(), c.get(2).asString(), ConsistencyClass.valueOf(c.get(4).asString()));
        }
        run.publish();
    }

    // --- The answers ----------------------------------------------------------------------------------------------------

    private static Set<String> codes(JsonNode reasons) {
        return stream(reasons).map(r -> r.get("code").asString()).collect(Collectors.toCollection(TreeSet::new));
    }

    private static Set<String> causes(JsonNode a) {
        return stream(a.get("causes")).map(r -> r.get("code").asString() + (r.get("detail").asString().isEmpty() ? "" : " " + r.get("detail").asString()))
                .collect(Collectors.toCollection(TreeSet::new));
    }

    private static String layer(JsonNode a, String name) {
        return a.get("layers").get(name).get("outcome").asString();
    }

    /** Names and codes only, so that the same seed says the same again. */
    private static String said(JsonNode a) {
        return a.get("outcome").asString() + " " + stream(a.get("layers")).map(l -> l.get("outcome").asString() + " " + codes(l.get("reasons"))).toList() + " "
                + stream(a.get("privileges")).map(p -> p.get("privilege").asString() + " " + p.get("outcome").asString()).toList() + " " + causes(a);
    }

    /**
     * Roles with settings: a CONFIRMED may be wrong, and says so. Here only that it can be is shown, and how. A DENIED may not. A privilege is another
     * question: no setting changes what a role holds, so each of the three is compared as everywhere.
     */
    private void settings(JsonNode sample, JsonNode q, JsonNode a, String login, List<String> found) {
        privileges(q, a, found);
        String happened = q.get(login == null ? WITHOUT : login).asString();
        boolean rows = happened.startsWith("rows ") && !happened.equals("rows 0");
        String outcome = a.get("outcome").asString();
        count("with settings: " + outcome);
        if (outcome.equals("DENIED") && rows) {
            found.add("false DENIED");
        }
        beginsAs(q, a, happened, found);
        causes(q, a, login, found);
        if (outcome.equals("UNKNOWN")) {
            count("with settings, UNKNOWN: " + why(sample, q, a, login, found));
        }
        if (outcome.equals("CONFIRMED") && !rows) {
            count("with settings of the role, which every answer declares as not observed: " + outcome + " and wrong");
            count("with settings: " + outcome + " and wrong, " + (sample.get("source").asString().contains("-starting-") ? "starting " : q.get("what").asString().split(" ")[0] + " ") + q.get("command").asString() + ", the server " + happened);
        }
    }

    private void judge(JsonNode sample, JsonNode q, JsonNode a, String login, List<String> found) {
        String happened = q.get(login == null ? WITHOUT : login).asString();
        String kind = q.get("kind").asString();
        String command = q.get("command").asString();
        String outcome = a.get("outcome").asString();
        String privileges = layer(a, "privileges");
        String security = layer(a, "rowSecurity");
        String admitted = layer(a, "login");
        String supposed = login == null ? "nothing supposed" : login;
        if (happened.startsWith("other")) {
            // The statement fails for everybody: foreign tables without a server, writing to a materialized view or a sequence.
            count("not compared: " + kind + " " + command);
            if (outcome.equals("CONFIRMED") || !(kind.equals("foreign-table") || kind.equals("sequence") || kind.equals("materialized-view") && !command.equals("READ_ROWS"))) {
                found.add("another error of the server");
            }
        } else {
            boolean loggedIn = !happened.equals("login");
            long rows = happened.startsWith("rows ") ? Long.parseLong(happened.substring(5)) : 0;
            boolean every = rows == q.get("all").asLong();
            boolean allowed = happened.startsWith("rows ") || happened.equals("policy");
            count("decided, " + supposed + ": " + outcome);
            count("decided, " + command + ": " + outcome);
            if (outcome.equals("CONFIRMED") && !every) {
                found.add("false CONFIRMED");
            }
            if (outcome.equals("DENIED") && rows > 0) {
                found.add("false DENIED");
            }
            if (admitted.equals("DENIED") && loggedIn || admitted.equals("CONFIRMED") && !loggedIn) {
                found.add("the layer of the login");
            }
            if (loggedIn && (privileges.equals("CONFIRMED") && !allowed || privileges.equals("DENIED") && allowed)) {
                found.add("the layer of the privileges");
            }
            if (allowed && (security.equals("CONFIRMED") && !every || security.equals("DENIED") && rows > 0)) {
                found.add("the layer of row security");
            }
            if (outcome.equals("UNKNOWN")) {
                count("UNKNOWN: " + why(sample, q, a, login, found));
            }
        }
        if (admitted.equals("CONFIRMED") && login == null) {
            found.add("a login is CONFIRMED, and nothing is supposed");
        }
        if (security.equals("DENIED") && !(q.get("rowSecurity").asBoolean() && !q.get("policy").asBoolean())) {
            found.add("row security that does not withhold the rows");
        }
        if (codes(a.get("layers").get("rowSecurity").get("reasons")).contains("role-settings-not-observed") && !(q.get("rowSecurity").asBoolean() && !q.get("policy").asBoolean())) {
            found.add("row security that does not withhold the rows");
        }
        if (security.equals("CONFIRMED") && q.get("rowSecurity").asBoolean()) {
            found.add("row security that applies is not seen");
        }
        privileges(q, a, found);
        causes(q, a, login, found);
        beginsAs(q, a, happened, found);
    }

    /** ALTER ROLE ... SET role is not observed: no role is refused for certain if a session of it could begin as one that is not. */
    private void beginsAs(JsonNode q, JsonNode a, String happened, List<String> found) {
        String outcome = a.get("outcome").asString();
        boolean session = !happened.equals("login") && q.get("CONNECT").asBoolean() && !layer(a, "login").equals("DENIED");
        if (outcome.equals("DENIED") && session) {
            boolean finds = q.get("switchFindsRows").asBoolean();
            count("DENIED after the login, and another role by SET ROLE " + (finds ? "finds rows" : "finds none"));
            if (finds) {
                found.add("a DENIED that a setting makes wrong");
            } else if (couldBegin(q, a)) {
                found.add("a DENIED where a role to begin as has every part");
            }
        }
        if (stream(a.get("layers")).anyMatch(l -> codes(l.get("reasons")).contains("role-settings-not-observed"))) {
            count("UNKNOWN for a role to begin as, which by SET ROLE " + (q.get("switchFindsRows").asBoolean() ? "finds rows" : "finds none"));
            if (!session || !couldBegin(q, a)) {
                found.add("no role to begin as has what is missing");
            }
        }
    }

    /** By the catalog: every part that is missing is one that a role to switch to has, on single columns too. */
    private static boolean couldBegin(JsonNode q, JsonNode a) {
        boolean all = true;
        boolean some = false;
        for (JsonNode p : a.get("privileges")) {
            // What may be held on every column is not missing for sure. CONNECT was asked for before.
            if (p.get("outcome").asString().equals("DENIED") && !p.get("privilege").asString().equals("CONNECT") && codes(p.get("reasons")).stream().noneMatch(ON_COLUMNS::contains)) {
                some = true;
                all &= holds(p).equals("USAGE") ? q.get("switchUSAGE").asBoolean() : q.get("switchPrivilege").asBoolean() || q.get("switchColumns").asBoolean();
            }
        }
        // A relation that was not observed denies nothing by itself, whatever the server knows of it.
        JsonNode rows = a.get("layers").get("rowSecurity");
        if (rows.get("outcome").asString().equals("DENIED") || codes(rows.get("reasons")).contains("role-settings-not-observed")) {
            some = true;
            all &= q.get("switchRows").asBoolean();
        }
        return some && all;
    }

    /** Each of the three privileges, as the server itself answers for it. */
    private static void privileges(JsonNode q, JsonNode a, List<String> found) {
        for (JsonNode p : a.get("privileges")) {
            boolean held = q.get(holds(p)).asBoolean();
            String said = p.get("outcome").asString();
            if (!q.get("kind").asString().equals("sequence") && (said.equals("CONFIRMED") && !held || said.equals("DENIED") && held)) {
                found.add("the privilege " + p.get("privilege").asString());
            }
        }
    }

    private static String holds(JsonNode privilege) {
        String p = privilege.get("privilege").asString();
        return p.equals("CONNECT") || p.equals("USAGE") ? p : "privilege";
    }

    /** Everything that refuses, by the catalog of the server, and nothing else. */
    private void causes(JsonNode q, JsonNode a, String login, List<String> found) {
        Set<String> said = causes(a);
        if (!a.get("outcome").asString().equals("DENIED")) {
            if (!said.isEmpty()) {
                found.add("a cause without a DENIED");
            }
            return;
        }
        Set<String> expected = new TreeSet<>();
        for (JsonNode p : a.get("privileges")) {
            // What may be held on every column refuses nothing for sure; the reasons of the privilege say so.
            if (p.get("outcome").asString().equals("DENIED") && codes(p.get("reasons")).stream().noneMatch(ON_COLUMNS::contains)) {
                expected.add("privilege-not-held " + p.get("privilege").asString());
                if (holds(p).equals("privilege") && q.get("onColumns").asBoolean()) {
                    found.add("held on columns, and not said");
                }
            }
        }
        if (layer(a, "rowSecurity").equals("DENIED")) {
            expected.add("no-policy-lets-a-row-through");
        }
        q.get("noLogin").forEach(c -> expected.add(c.asString()));
        if (WITH.equals(login) && q.get("expired").asBoolean()) {
            expected.add("password-expired");
        }
        if (said.contains("database-takes-no-connection")) {
            expected.add("database-takes-no-connection"); // Taken back before the catalog was read: the login itself has judged it.
        }
        if (!said.equals(expected)) {
            found.add("the causes");
        }
        said.forEach(c -> count("a cause: " + c));
    }

    /** Every UNKNOWN has a reason that the server confirms. */
    private static String why(JsonNode sample, JsonNode q, JsonNode a, String login, List<String> found) {
        String kind = q.get("kind").asString();
        Set<String> codes = new TreeSet<>();
        for (JsonNode l : a.get("layers")) {
            if (l.get("outcome").asString().equals("UNKNOWN")) {
                codes.addAll(codes(l.get("reasons")));
            }
        }
        if (codes.contains("role-settings-not-observed")) {
            return "a session could begin as another role"; // beginsAs() has asked the server
        }
        boolean open = layer(a, "privileges").equals("UNKNOWN") || layer(a, "rowSecurity").equals("UNKNOWN");
        if (!open && login == null && codes.contains("pg-hba-not-observed")) {
            return "nothing is supposed about the login";
        }
        if (!q.get("covered").asBoolean() && codes.contains("object-not-observed")) {
            return "outside the discovery";
        }
        if (!sample.get("everythingRead").asBoolean() && codes.stream().anyMatch(c -> c.startsWith("coverage-"))) {
            return "a run that could not read everything proves no absence"; // a refusal of the login too, as in M2-7
        }
        if (codes.contains("no-such-request") && Set.of("materialized-view", "sequence").contains(kind)) {
            return "no statement does this";
        } else if (codes.contains("view-definition-not-observed") && kind.equals("view") || codes.contains("materialized-view-state-not-observed") && kind.equals("materialized-view")
                || codes.contains("foreign-data-not-observed") && kind.equals("foreign-table")) {
            return "a " + kind;
        } else if (codes.contains("policy-not-evaluated") && q.get("rowSecurity").asBoolean() && q.get("policy").asBoolean()) {
            return "a policy applies";
        } else if (codes.contains("columns-not-observed") && q.get("onColumns").asBoolean()) {
            return "granted on columns";
        }
        found.add("an UNKNOWN that nothing explains");
        return "not explained";
    }

    // --- The report -----------------------------------------------------------------------------------------------------

    private synchronized void count(String what) {
        counts.merge(what, 1L, Long::sum);
    }

    private synchronized void wrong(String kind, String what) {
        seenWrong = true;
        count("WRONG");
        count("WRONG, " + kind);
        if (counts.get("WRONG, " + kind) <= 4) {
            wrong.add(what);
        }
    }

    private void report(Path file) throws Exception {
        List<String> out = new ArrayList<>();
        counts.forEach((k, v) -> out.add(k + "\t" + v));
        out.add("digest of the questions\t" + digest(List.copyOf(questions.values())));
        out.add("digest of the answers\t" + digest(List.copyOf(answers.values())));
        wrong.forEach(w -> out.add("EXAMPLE\t" + w));
        Files.write(file, out);
        out.forEach(System.out::println);
    }
}
