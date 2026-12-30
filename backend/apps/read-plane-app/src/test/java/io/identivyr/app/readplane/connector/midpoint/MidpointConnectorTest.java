package io.identivyr.app.readplane.connector.midpoint;

import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.DIRECTORY;
import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.MARKER;
import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.READER;
import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.READER_ROLE;
import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.TEMPLATE;
import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.add;
import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.given;
import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.map;
import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.mapped;
import static io.identivyr.app.readplane.connector.midpoint.FakeMidpoint.reference;
import static io.identivyr.app.readplane.connector.midpoint.MidpointConnector.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.app.readplane.connector.midpoint.MidpointTransport.Response;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorConformance;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.HealthStatus;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RelationshipObservation;
import io.identivyr.observation.RelationshipType;
import io.identivyr.observation.RunId;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.Uncertainty;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The midPoint connector against a midPoint in memory: what it reports, what it refuses, and what it never asks for or keeps. */
class MidpointConnectorTest {

    private static final Set<String> PEOPLE_LIST = Set.of("person", "assignment", "has-assignment", "gives", "has-role", "has-account");
    private final FakeMidpoint midpoint = new FakeMidpoint();
    private String adaGuid;
    private String salesGuid;

    @BeforeEach
    void company() {
        salesGuid = midpoint.role("sales");
        midpoint.role("finance");
        adaGuid = midpoint.person("ada", "1001");
        midpoint.person("bruno", "1002");
        midpoint.person("carla", null);
        midpoint.assign("ada", "sales", given("user"));
        midpoint.assign("bruno", "sales", mapped(TEMPLATE, "ObjectTemplateType"));
        midpoint.assign("bruno", "finance", mapped(DIRECTORY, "ResourceType"));
    }

    // --- Running --------------------------------------------------------------------------------

    private static ConnectorConfiguration configuration(Map<String, String> more) {
        Map<String, String> settings = new HashMap<>(Map.of("server", "https://midpoint.test", "user", "identivyr", "ca-file", "/unused",
                "directory-resource", DIRECTORY, "page-size", "2"));
        settings.putAll(more);
        return new ConnectorConfiguration(new ConnectorInstanceId("mp-1"), new SourceSystemKey("corp-midpoint"), settings);
    }

    private MidpointConnector connector(Map<String, String> more) throws ConnectorException {
        return new MidpointConnector(configuration(more), Clock.systemUTC(), midpoint, Duration.ZERO);
    }

    private record Run(DiscoveryResult result, List<ObjectObservation> objects, List<RelationshipObservation> relationships) {

        Map<String, String> facts(String id) {
            return objects.stream().filter(o -> o.object().nativeId().value().equals(id)).findFirst().orElseThrow().facts().values();
        }

        Set<String> links(RelationshipType type) {
            return relationships.stream().filter(r -> r.type().equals(type)).map(r -> r.from().nativeId().value() + ">" + r.to().nativeId().value())
                    .collect(Collectors.toSet());
        }

        Set<String> codes() {
            return result.problems().stream().map(Problem::code).collect(Collectors.toSet());
        }

        Set<String> partial() {
            return result.coverage().stream().filter(c -> c.status() != CoverageStatus.COMPLETE).map(c -> c.type().value().substring(9)).collect(Collectors.toSet());
        }

        Set<String> fuzzy() {
            return result.coverage().stream().filter(c -> c.consistency() == ConsistencyClass.FUZZY).map(c -> c.type().value().substring(9))
                    .collect(Collectors.toSet());
        }

        boolean clean() {
            return partial().isEmpty() && fuzzy().isEmpty() && result.problems().isEmpty();
        }
    }

    private Run run(String... settings) throws ConnectorException {
        Map<String, String> more = new HashMap<>();
        for (int i = 0; i < settings.length; i += 2) {
            more.put(settings[i], settings[i + 1]);
        }
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = connector(more).discoverFull(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(60)), new ObservationSink() {
            @Override
            public void object(ObjectObservation o) {
                objects.add(o);
            }

            @Override
            public void relationship(RelationshipObservation r) {
                relationships.add(r);
            }
        });
        return new Run(result, objects, relationships);
    }

    private void refused(ErrorClass errorClass, String code, String... settings) {
        ConnectorException e = catchThrowableOfType(ConnectorException.class, () -> run(settings));
        assertThat(e).as(code).isNotNull();
        assertThat(e.code()).isEqualTo(code);
        assertThat(e.errorClass()).isEqualTo(errorClass);
        assertThat(e.toString()).doesNotContain(MARKER);
    }

    /** Refused before anything about anybody else was asked for. */
    private void refusedFirst() {
        midpoint.asked.clear();
        refused(ErrorClass.AUTHORIZATION, "midpoint.identity-not-as-expected");
        assertThat(midpoint.asked).extracting(Question::kind).isSubsetOf(Question.Kind.SELF, Question.Kind.ROLE);
    }

    private String person(String name) {
        return midpoint.id(midpoint.people, name);
    }

    private String role(String name) {
        return midpoint.id(midpoint.roles, name);
    }

    private String shadow(String name) {
        return midpoint.id(midpoint.shadows, name);
    }

    @SuppressWarnings("unchecked")
    private String origin(Run r, String person, int index) {
        Object all = midpoint.people.get(person).get("assignment");
        Map<String, Object> a = (Map<String, Object>) (all instanceof List<?> l ? l.get(index) : all);
        return r.facts(person(person) + "/" + a.get("@id")).get("origin");
    }

    // --- What it reports ------------------------------------------------------------------------

    @Test
    void conforms() throws Exception {
        assertThat(ConnectorConformance.check(connector(Map.of()), configuration(Map.of()))).isEmpty();
    }

    @Test
    @DisplayName("A quiet midPoint: every entry complete and bracketed, and nothing uncertain")
    void quiet() throws Exception {
        Run r = run();
        assertThat(r.clean()).as("%s %s %s", r.partial(), r.fuzzy(), r.codes()).isTrue();
        assertThat(r.result().coverage()).hasSize(10).allMatch(c -> c.consistency() == ConsistencyClass.BRACKETED);
        assertThat(r.objects()).hasSize(4 + 4 + 4 + 3 + 2).allMatch(o -> o.uncertainties().isEmpty());
        assertThat(r.relationships()).allMatch(o -> o.uncertainties().isEmpty());
        assertThat(r.result().sourceIdentity().orElseThrow()).matches("[0-9a-f]{64}");
    }

    @Test
    @DisplayName("People, roles, accounts and groups with their facts; times in one form; nobody's name")
    void facts() throws Exception {
        midpoint.people.get("bruno").put("activation", map("administrativeStatus", "disabled", "effectiveStatus", "disabled"));
        midpoint.shadows.get("bruno").put("activation", map("administrativeStatus", "disabled"));
        midpoint.shadows.get("carla").put("dead", true);
        midpoint.shadows.get("carla").remove("primaryIdentifierValue");
        midpoint.shadows.get("sales").put("primaryIdentifierValue", salesGuid.toUpperCase(java.util.Locale.ROOT));
        Run r = run();
        assertThat(r.facts(person("ada"))).isEqualTo(Map.of("employee_number", "1001", "effective_status", "enabled", "created_at", "2026-12-27T10:00:00Z"));
        assertThat(r.facts(person("bruno"))).containsEntry("administrative_status", "disabled").containsEntry("effective_status", "disabled");
        assertThat(r.facts(person("carla"))).doesNotContainKey("employee_number");
        assertThat(r.facts(role("sales"))).isEqualTo(Map.of("name", "sales", "effective_status", "enabled", "created_at", "2026-12-27T10:24:19.210Z",
                "modified_at", "2026-12-27T10:30:00Z"));
        assertThat(r.facts(shadow("ada"))).isEqualTo(Map.of("directory_object_guid", adaGuid, "exists", "true", "administrative_status", "enabled"));
        assertThat(r.facts(shadow("bruno"))).containsEntry("administrative_status", "disabled");
        assertThat(r.facts(shadow("carla"))).isEqualTo(Map.of("dead", "true", "exists", "true", "administrative_status", "enabled"));
        assertThat(r.facts(shadow("sales"))).containsEntry("directory_object_guid", salesGuid);
        // As words: "ada" may be a piece of a random identifier.
        assertThat(r.objects().toString() + r.objects().stream().map(o -> o.facts().values()).toList() + r.relationships())
                .doesNotContainPattern("\\b(ada|bruno|carla)\\b").doesNotContain(MARKER);
    }

    @Test
    void links() throws Exception {
        Run r = run();
        assertThat(r.links(HAS_ACCOUNT)).containsExactlyInAnyOrder(person("ada") + ">" + shadow("ada"), person("bruno") + ">" + shadow("bruno"),
                person("carla") + ">" + shadow("carla"));
        assertThat(r.links(PROJECTS_TO)).containsExactlyInAnyOrder(role("sales") + ">" + shadow("sales"), role("finance") + ">" + shadow("finance"));
        assertThat(r.links(HAS_ROLE)).containsExactlyInAnyOrder(READER + ">" + READER_ROLE, person("ada") + ">" + role("sales"),
                person("bruno") + ">" + role("sales"), person("bruno") + ">" + role("finance"));
        assertThat(r.links(HAS_ASSIGNMENT)).hasSize(4).filteredOn(l -> l.startsWith(person("bruno"))).hasSize(2)
                .allMatch(l -> l.contains(">" + person("bruno") + "/"));
        assertThat(r.links(GIVES)).hasSize(4).filteredOn(l -> l.startsWith(person("ada") + "/")).singleElement().asString().endsWith(">" + role("sales"));
    }

    @Test
    @DisplayName("A role that a person has through another role or an organization is given by the assignment at the start of the path")
    void indirect() throws Exception {
        int org = midpoint.assign("ada", reference(TEMPLATE, "OrgType", "default"), given("rest"));
        midpoint.had("ada", "finance", org, map("segmentOrder", 2, "inducementId", 77, "assignmentId", 78));
        Run r = run();
        assertThat(r.links(HAS_ROLE)).contains(person("ada") + ">" + role("finance"));
        assertThat(r.links(GIVES)).contains(person("ada") + "/" + org + ">" + role("finance")).hasSize(5);
        assertThat(r.facts(person("ada") + "/" + org)).containsEntry("to_role", "false").containsEntry("origin", "given");
    }

    @Test
    @DisplayName("Only the first step of a path is an assignment of the person, also if a later one has the number of another of theirs")
    void aLaterStep() throws Exception {
        int first = midpoint.assign("carla", reference(role("sales"), "RoleType", "default"), given("rest"));
        int other = midpoint.assign("carla", reference(role("sales"), "RoleType", "default"), given("rest"));
        midpoint.had("carla", "finance", first, map("segmentOrder", 2, "inducementId", 77, "assignmentId", other));
        assertThat(run().links(GIVES)).contains(person("carla") + "/" + first + ">" + role("finance"))
                .doesNotContain(person("carla") + "/" + other + ">" + role("finance"));
    }

    @Test
    @DisplayName("Without a path, with one of somebody else, or with one to an assignment that isn't there, the role is had and nothing gives it")
    void withoutPath() throws Exception {
        add(midpoint.people.get("ada"), "roleMembershipRef", reference(role("finance"), "RoleType", "default"));
        midpoint.had("carla", "sales", 999);
        midpoint.had("carla", "finance", midpoint.assign("carla", reference(role("sales"), "RoleType", "default"), given("rest")));
        Object paths = ((List<?>) midpoint.people.get("carla").get("roleMembershipRef")).getLast();
        String text = new String(FakeMidpoint.bytes(paths));
        midpoint.instead = FakeMidpoint.tampered(Question.Kind.PEOPLE, b -> { }, text, text.replace(person("carla"), person("bruno")));
        Run r = run();
        assertThat(r.links(HAS_ROLE)).contains(person("ada") + ">" + role("finance"), person("carla") + ">" + role("sales"), person("carla") + ">" + role("finance"));
        assertThat(r.links(GIVES)).hasSize(4).noneMatch(l -> l.startsWith(person("carla")));
    }

    @Test
    @DisplayName("Two assignments that give one role are both reported")
    void twice() throws Exception {
        midpoint.assign("ada", "sales", mapped(DIRECTORY, "ResourceType"));
        Run r = run();
        assertThat(r.links(GIVES)).filteredOn(l -> l.startsWith(person("ada") + "/")).hasSize(2).allMatch(l -> l.endsWith(">" + role("sales")));
        assertThat(r.links(HAS_ROLE)).filteredOn(l -> l.startsWith(person("ada"))).hasSize(1);
    }

    // --- Where an assignment comes from ---------------------------------------------------------

    static Stream<Arguments> origins() {
        Map<String, Object> nobody = map("acquisition", map("channel", "x#rest", "timestamp", FakeMidpoint.MADE));
        Map<String, Object> both = new HashMap<>(given("rest"));
        both.putAll(mapped(DIRECTORY, "ResourceType"));
        Map<String, Object> twice = map("acquisition", List.of(given("rest").get("acquisition"), given("user").get("acquisition")));
        Map<String, Object> more = new HashMap<>(given("rest"));
        more.put("somethingNew", map("a", MARKER));
        return Stream.of(Arguments.of("given", given("rest")), Arguments.of("given", given("user")), Arguments.of("given", twice),
                Arguments.of("unknown", given("import")), Arguments.of("unknown", given("init")), Arguments.of("unknown", nobody),
                Arguments.of("initial", map("acquisition", map("channel", "x#init"))),
                Arguments.of("by-rule", mapped(TEMPLATE, "ObjectTemplateType")), Arguments.of("from-directory", mapped(DIRECTORY, "ResourceType")),
                Arguments.of("by-rule", mapped("e0800000-0000-0000-0000-000000000002", "ResourceType")),
                Arguments.of("unknown", mapped(TEMPLATE, "RoleType")), Arguments.of("unknown", map("mappingSpecification", map("mappingName", "x"))),
                Arguments.of("unknown", both), Arguments.of("unknown", more), Arguments.of("unknown", map()),
                Arguments.of("unknown", List.of(given("rest"), mapped(DIRECTORY, "ResourceType"))), Arguments.of("given", List.of(given("rest"), given("rest"))));
    }

    @ParameterizedTest
    @MethodSource("origins")
    @DisplayName("Given by somebody, by a rule, copied from the directory, or unknown; two sources that disagree are unknown")
    void origin(String expected, Object provenance) throws Exception {
        midpoint.assign("carla", reference(role("sales"), "RoleType", "default"), provenance);
        assertThat(origin(run(), "carla", 0)).isEqualTo(expected);
    }

    @Test
    void anAssignmentWithoutMetadataIsOfUnknownOrigin() throws Exception {
        midpoint.people.get("carla").put("assignment", map("@id", 1, "targetRef", reference(role("sales"), "RoleType", "default")));
        assertThat(run().facts(person("carla") + "/1")).isEqualTo(Map.of("origin", "unknown", "to_role", "true"));
    }

    @Test
    @DisplayName("What isn't a role, or is another relation to it, is not reported as had")
    void others() throws Exception {
        midpoint.assign("ada", reference(role("finance"), "RoleType", "approver"), given("rest"));
        midpoint.assign("ada", reference(role("finance"), "OrgType", "default"), given("rest"));
        add(midpoint.people.get("ada"), "roleMembershipRef", reference(role("finance"), "RoleType", "approver"));
        add(midpoint.people.get("ada"), "roleMembershipRef", reference(role("finance"), "OrgType", "default"));
        midpoint.shadow("elsewhere", "account", "default", "e0800000-0000-0000-0000-000000000002");
        add(midpoint.people.get("ada"), "linkRef", reference(shadow("elsewhere"), "ShadowType", "default"));
        Run r = run();
        assertThat(r.clean()).isTrue();
        assertThat(r.facts(person("ada"))).containsEntry("other_accounts", "1");
        assertThat(r.links(HAS_ROLE)).doesNotContain(person("ada") + ">" + role("finance"));
        assertThat(r.links(GIVES)).hasSize(4);
        assertThat(r.links(HAS_ASSIGNMENT)).hasSize(6);
        assertThat(r.links(HAS_ACCOUNT)).hasSize(3);
        assertThat(r.objects()).noneMatch(o -> o.object().nativeId().value().equals(shadow("elsewhere")));
    }

    @Test
    @DisplayName("A role that a person still has and that is gone is reported, and said to lead nowhere")
    void dangling() throws Exception {
        String gone = "d0000000-0000-0000-0000-000000000001";
        add(midpoint.people.get("carla"), "roleMembershipRef", reference(gone, "RoleType", "default"));
        Run r = run();
        assertThat(r.relationships()).filteredOn(x -> x.to().nativeId().value().equals(gone)).singleElement()
                .satisfies(x -> assertThat(x.uncertainties()).containsExactly(Uncertainty.UNRESOLVED_REFERENCE));
    }

    // --- What the reader may do -----------------------------------------------------------------

    private static final String WRITE = "http://midpoint.evolveum.com/xml/ns/public/security/authorization-model-3#modify";

    static Stream<Arguments> wrongReaders() {
        return Stream.of(
                wrong("a second role", m -> m.assign("identivyr", "sales", given("rest"))),
                wrong("no role", m -> m.people.get("identivyr").remove("assignment")),
                wrong("an organization", m -> m.assign("identivyr", reference(TEMPLATE, "OrgType", "default"), given("rest"))),
                wrong("another person's deputy", m -> m.assign("identivyr", reference(TEMPLATE, "UserType", "deputy"), given("rest"))),
                wrong("an assignment without a target", m -> add(m.people.get("identivyr"), "assignment", map("@id", 99))),
                wrong("only the role's owner", m -> m.people.get("identivyr").put("assignment", map("@id", 1, "targetRef", reference(READER_ROLE, "RoleType", "owner")))),
                wrong("a role taken away that may still work", m -> add(m.people.get("identivyr"), "roleMembershipRef", reference(TEMPLATE, "RoleType", "default"))),
                wrong("a role inside the reader's role", m -> m.roles.get("IDENTIVYR reader").put("inducement", map("targetRef", reference(TEMPLATE, "RoleType", "default")))),
                wrong("a role of the reader's role", m -> m.roles.get("IDENTIVYR reader").put("assignment", map("targetRef", reference(TEMPLATE, "ArchetypeType", "default")))),
                wrong("no authorizations to be seen", m -> m.roles.get("IDENTIVYR reader").remove("authorization")),
                wrong("the role not to be seen", m -> m.instead = (q, r) -> q.kind() == Question.Kind.ROLE ? FakeMidpoint.list(List.of(), 0) : r),
                wrong("one more authorization", m -> add(m.roles.get("IDENTIVYR reader"), "authorization", map("action", WRITE))),
                wrong("the same authorization twice", m -> add(m.roles.get("IDENTIVYR reader"), "authorization", m.right(4))),
                wrong("one more action", m -> add(m.right(1), "action", WRITE)),
                wrong("another action", m -> m.right(1).put("action", WRITE)),
                wrong("one more REST action", m -> add(m.right(0), "action", "x/authorization-rest-3#modifyObject")),
                wrong("one more field", m -> add(m.right(1), "item", "credentials")),
                wrong("another type", m -> m.right(2).put("object", map("type", "#OrgType"))),
                wrong("no type", m -> m.right(2).remove("object")),
                wrong("a condition on the type", m -> m.right(1).put("object", map("type", "#UserType", "special", "self"))),
                wrong("a condition on the people", m -> m.right(1).put("object", map("type", "#UserType", "filter", map("equal", map("path", "x"))))),
                wrong("another role than its own", m -> m.right(3).put("object", map("type", "#RoleType", "filter", map("inOid", map("value", TEMPLATE))))),
                wrong("two roles", m -> m.right(3).put("object", map("type", "#RoleType", "filter", map("inOid", map("value", List.of(READER_ROLE, TEMPLATE)))))),
                wrong("its own role on one more condition", m -> m.right(3).put("object", map("type", "#RoleType", "filter",
                        map("inOid", map("value", READER_ROLE), "equal", map("path", "x"))))),
                wrong("two objects", m -> m.right(3).put("object", List.of(map("type", "#RoleType"), map("type", "#UserType")))),
                wrong("a refusal", m -> m.right(1).put("decision", "deny")),
                wrong("a phase", m -> m.right(1).put("phase", "request")),
                wrong("all fields but some", m -> m.right(1).put("exceptItem", "name")));
    }

    private static Arguments wrong(String what, Consumer<FakeMidpoint> change) {
        return Arguments.of(what, change);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("wrongReaders")
    @DisplayName("A reader whose rights are not exactly those expected is refused before anything else is read")
    void wrongReader(String what, Consumer<FakeMidpoint> change) {
        change.accept(midpoint);
        refusedFirst();
    }

    @Test
    @DisplayName("Each field that is taken from the rights: midPoint would answer with less and not say so")
    void lessIsRefusedToo() {
        for (int right = 0; right < 5; right++) {
            String of = right == 0 ? "action" : "item";
            List<?> all = List.copyOf((List<?>) midpoint.right(right).get(of));
            for (Object one : all) {
                midpoint.right(right).put(of, all.stream().filter(x -> x != one).toList());
                refusedFirst();
            }
            midpoint.right(right).put(of, all);
        }
        for (int right = 0; right < 5; right++) {
            Map<String, Object> own = midpoint.roles.get("IDENTIVYR reader");
            own.put("authorization", FakeMidpoint.authorizations());
            ((List<?>) own.get("authorization")).remove(right);
            refusedFirst();
        }
    }

    @Test
    void whatDoesNotMatterInTheRightsIsAccepted() throws Exception {
        midpoint.right(1).put("decision", "allow");
        midpoint.right(1).put("description", "for IDENTIVYR");
        midpoint.right(2).put("object", map("type", "RoleType"));
        assertThat(run().clean()).isTrue();
    }

    @Test
    @DisplayName("The reader's role: one answer, and about that role")
    void anotherRoleInTheAnswer() {
        midpoint.instead = (q, r) -> q.kind() == Question.Kind.ROLE ? new Response(r.status(), r.body(), OptionalLong.of(2), r.retryAfter()) : r;
        refused(ErrorClass.AUTHORIZATION, "midpoint.identity-not-as-expected");
        String own = "\"oid\":\"" + role("IDENTIVYR reader") + "\"";
        midpoint.instead = FakeMidpoint.tampered(Question.Kind.ROLE, b -> assertThat(new String(b)).containsOnlyOnce(own), own,
                "\"oid\":\"e0800000-0000-0000-0000-0000000000ff\"");
        refused(ErrorClass.AUTHORIZATION, "midpoint.identity-not-as-expected");
    }

    @Test
    @DisplayName("Rights that change between the two readings stop the run")
    void rightsChange() {
        midpoint.onQuestion(firstReading() + 1, () -> add(midpoint.right(1), "action", WRITE));
        refused(ErrorClass.AUTHORIZATION, "midpoint.identity-not-as-expected");
    }

    /** How many questions one reading takes. */
    private int firstReading() {
        try {
            run();
        } catch (ConnectorException e) {
            throw new AssertionError(e);
        }
        int questions = midpoint.asked.size() / 2;
        midpoint.asked.clear();
        return questions;
    }

    // --- Which midPoint -------------------------------------------------------------------------

    @Test
    void theInstanceIsPinned() throws Exception {
        String identity = run().result().sourceIdentity().orElseThrow();
        assertThat(run("instance-identity", identity).clean()).isTrue();
        midpoint.roles.get("Superuser").put("@metadata", map("storage", map("createTimestamp", "2026-12-27T10:24:19.211Z")));
        assertThat(run().result().sourceIdentity().orElseThrow()).isNotEqualTo(identity);
        midpoint.asked.clear();
        refused(ErrorClass.CONFIGURATION, "midpoint.instance-mismatch", "instance-identity", identity);
        assertThat(midpoint.asked).extracting(Question::kind).isSubsetOf(Question.Kind.SELF, Question.Kind.ROLE);
        midpoint.roles.get("Superuser").put("@metadata", map("storage", map("createTimestamp", "soon")));
        refused(ErrorClass.INVALID_SOURCE_DATA, "midpoint.identity-not-readable");
        midpoint.roles.get("Superuser").remove("@metadata");
        refused(ErrorClass.INVALID_SOURCE_DATA, "midpoint.identity-not-readable");
        midpoint.roles.remove("Superuser");
        refused(ErrorClass.AUTHORIZATION, "midpoint.identity-not-as-expected");
    }

    @Test
    void anotherInstanceForTheSecondReading() {
        midpoint.onQuestion(firstReading() + 2, () -> midpoint.roles.get("Superuser").put("@metadata",
                map("storage", map("createTimestamp", "2026-12-27T11:00:00Z"))));
        refused(ErrorClass.INVALID_SOURCE_DATA, "midpoint.instance-changed");
    }

    // --- Two readings ---------------------------------------------------------------------------

    static Stream<Arguments> changes() {
        return Stream.of(
                Arguments.of("a new person", Set.of("person"), change(m -> m.people.put("dario", map("oid", "d0000000-0000-0000-0000-000000000009")))),
                Arguments.of("a person gone", PEOPLE_LIST, change(m -> m.people.remove("ada"))),
                Arguments.of("an assignment", Set.of("assignment", "has-assignment", "gives", "has-role"), change(m -> m.assign("carla", "sales", given("rest")))),
                Arguments.of("what a person has", Set.of("has-role", "gives"), change(m -> m.people.get("ada").remove("roleMembershipRef"))),
                Arguments.of("a person disabled", Set.of("person"), change(m -> m.people.get("ada").put("activation", map("effectiveStatus", "disabled")))),
                Arguments.of("a role renamed", Set.of("role"), change(m -> m.roles.get("sales").put("name", "sales-2"))),
                Arguments.of("an account's state", Set.of("account"), change(m -> m.shadows.get("ada").put("activation", map("administrativeStatus", "disabled")))),
                Arguments.of("a group gone", Set.of("directory-group", "projects-to"), change(m -> m.shadows.remove("sales"))));
    }

    private static Consumer<FakeMidpoint> change(Consumer<FakeMidpoint> c) {
        return c;
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("changes")
    @DisplayName("What differs between the readings is fuzzy, by type, and the rest keeps its claim")
    void changed(String what, Set<String> fuzzy, Consumer<FakeMidpoint> change) throws Exception {
        midpoint.onQuestion(firstReading() + 1, () -> change.accept(midpoint));
        Run r = run();
        assertThat(new TreeSet<>(r.fuzzy())).isEqualTo(new TreeSet<>(fuzzy));
        assertThat(r.objects()).filteredOn(o -> fuzzy.contains(o.object().type().value().substring(9)))
                .allMatch(o -> o.uncertainties().contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
        assertThat(r.partial()).isEmpty();
    }

    @Test
    @DisplayName("Looking changes only the reader's own version: that is no difference")
    void theReaderLeavesATrace() throws Exception {
        for (int i = 1; i <= 2 * firstReading(); i++) {
            String version = Integer.toString(i);
            midpoint.onQuestion(i, () -> midpoint.people.get("identivyr").put("version", version));
        }
        assertThat(run().clean()).isTrue();
    }

    /** The answer to the pages of a list of people, changed in one of the two readings. */
    private void people(int reading, java.util.function.UnaryOperator<Response> change) {
        int[] seen = {0};
        midpoint.instead = (q, r) -> q.kind() == Question.Kind.PEOPLE && q.body().orElseThrow().contains("\"offset\":0,") && ++seen[0] == reading
                ? change.apply(r) : r;
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 2})
    @DisplayName("One that comes twice instead of another, in either reading: the count is right and the list isn't")
    void twiceForMissing(int reading) throws Exception {
        List<Map<String, Object>> page = List.of(midpoint.people.get("ada"), midpoint.people.get("ada"));
        people(reading, r -> FakeMidpoint.list(page, r.total().getAsLong()));
        Run r = run();
        assertThat(r.fuzzy()).containsAll(PEOPLE_LIST).doesNotContain("role", "account", "directory-group", "projects-to");
        assertThat(r.partial()).as("only the first reading is reported").isEqualTo(reading == 1 ? PEOPLE_LIST : Set.of());
    }

    @Test
    @DisplayName("One that comes twice, and nothing seems to be missing: the list moved all the same")
    void twiceAndNoneMissing() throws Exception {
        Map<String, Object> ada = midpoint.people.get("ada");
        people(1, r -> {
            List<Map<String, Object>> page = new ArrayList<>(midpoint.people.values());
            page.add(ada);
            return FakeMidpoint.list(page.subList(page.size() - 1 - midpoint.people.size(), page.size()), r.total().getAsLong());
        });
        Run r = run("page-size", "100");
        assertThat(r.fuzzy()).isEqualTo(PEOPLE_LIST);
        assertThat(r.partial()).isEmpty();
    }

    @Test
    @DisplayName("One that comes twice instead of another in both readings alike: they agree, and the list isn't trusted")
    void twiceInBoth() throws Exception {
        midpoint.instead = (q, r) -> q.kind() == Question.Kind.PEOPLE && q.body().orElseThrow().contains("\"offset\":0,")
                ? FakeMidpoint.list(List.of(midpoint.people.get("ada"), midpoint.people.get("ada")), r.total().getAsLong()) : r;
        Run r = run();
        assertThat(r.fuzzy()).isEqualTo(PEOPLE_LIST);
        assertThat(r.partial()).isEqualTo(PEOPLE_LIST);
    }

    @Test
    @DisplayName("A short page isn't the last one; fewer than midPoint counts is partial, in both readings alike")
    void shortPage() throws Exception {
        midpoint.instead = (q, r) -> q.kind() == Question.Kind.PEOPLE && q.body().orElseThrow().contains("\"offset\":0,")
                ? FakeMidpoint.list(List.of(midpoint.people.get("ada")), r.total().getAsLong()) : r;
        Run r = run();
        assertThat(r.partial()).isEqualTo(PEOPLE_LIST);
        assertThat(r.codes()).containsExactly("midpoint.count-differs");
        assertThat(r.fuzzy()).isEmpty();
        assertThat(r.objects()).anyMatch(o -> o.object().nativeId().value().equals(person("carla")));
    }

    @Test
    void anEmptyListOfAccountsLeavesPeopleWithOthers() throws Exception {
        midpoint.shadows.values().removeIf(s -> s.get("kind").equals("account"));
        Run r = run();
        assertThat(r.clean()).isTrue();
        assertThat(r.links(HAS_ACCOUNT)).isEmpty();
        assertThat(r.facts(person("ada"))).containsEntry("other_accounts", "1");
    }

    // --- Answers that can't be used -------------------------------------------------------------

    @ParameterizedTest
    @CsvSource({"PEOPLE, oid, name", "PEOPLE, employeeNumber, emailAddress", "ROLES, name, description", "ACCOUNTS, exists, attributes",
            "GROUPS, exists, credentials", "SELF, version, name", "ROLE, version, x"})
    @DisplayName("A field that the rights leave out: refused, and neither its name nor its value is said")
    void unexpectedField(Question.Kind kind, String known, String unknown) {
        midpoint.instead = FakeMidpoint.tampered(kind, b -> { }, "\"" + known + "\":", "\"" + unknown + "\":\"" + MARKER + "\",\"" + known + "\":");
        refused(ErrorClass.AUTHORIZATION, "midpoint.unexpected-field");
    }

    @Test
    void theSameFieldTwice() {
        midpoint.instead = FakeMidpoint.tampered(Question.Kind.PEOPLE, b -> { }, "\"employeeNumber\":", "\"employeeNumber\":\"9\",\"employeeNumber\":");
        refused(ErrorClass.AUTHORIZATION, "midpoint.unexpected-field");
    }

    static Stream<Arguments> uselessAnswers() {
        Response list = FakeMidpoint.list(List.of(), 0);
        return Stream.of(
                Arguments.of("no count", new Response(200, list.body(), OptionalLong.empty(), Duration.ZERO), "midpoint.invalid-response"),
                Arguments.of("cut", new Response(200, java.util.Arrays.copyOf(list.body(), list.body().length - 1), OptionalLong.of(0), Duration.ZERO), "midpoint.invalid-response"),
                Arguments.of("empty", new Response(200, new byte[0], OptionalLong.of(0), Duration.ZERO), "midpoint.invalid-response"),
                Arguments.of("an array", new Response(200, "[]".getBytes(), OptionalLong.of(0), Duration.ZERO), "midpoint.invalid-response"),
                Arguments.of("more after it", new Response(200, (new String(list.body()) + "{}").getBytes(), OptionalLong.of(0), Duration.ZERO), "midpoint.invalid-response"),
                Arguments.of("the outcome of an operation", new Response(200, FakeMidpoint.bytes(map("object", map("@type", "c:OperationResultType"))),
                        OptionalLong.of(0), Duration.ZERO), "midpoint.invalid-response"),
                Arguments.of("an object without identifier", FakeMidpoint.list(List.of(map("employeeNumber", "1")), 1), "midpoint.invalid-response"),
                Arguments.of("a redirect", new Response(302, new byte[0], OptionalLong.empty(), Duration.ZERO), "midpoint.unexpected-status"),
                Arguments.of("a refusal", new Response(403, new byte[0], OptionalLong.empty(), Duration.ZERO), "midpoint.forbidden"),
                Arguments.of("not signed in", new Response(401, new byte[0], OptionalLong.empty(), Duration.ZERO), "midpoint.unauthenticated"),
                Arguments.of("broken", new Response(500, new byte[0], OptionalLong.empty(), Duration.ZERO), "midpoint.server-error"),
                Arguments.of("too busy", new Response(429, new byte[0], OptionalLong.empty(), Duration.ZERO), "midpoint.throttled"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("uselessAnswers")
    void uselessAnswer(String what, Response answer, String code) {
        midpoint.instead = (q, r) -> q.kind() == Question.Kind.PEOPLE ? answer : r;
        ConnectorException e = catchThrowableOfType(ConnectorException.class, this::run);
        assertThat(e).isNotNull();
        assertThat(e.code()).isEqualTo(code);
        assertThat(midpoint.asked).filteredOn(q -> q.kind() == Question.Kind.PEOPLE).hasSize(code.endsWith("error") || code.endsWith("throttled") ? 3 : 1);
    }

    @Test
    @DisplayName("Accounts of another resource than asked for: the condition was not understood")
    void anotherResource() {
        midpoint.instead = FakeMidpoint.tampered(Question.Kind.ACCOUNTS, b -> { }, DIRECTORY, TEMPLATE);
        refused(ErrorClass.INVALID_SOURCE_DATA, "midpoint.invalid-response");
        midpoint.instead = FakeMidpoint.tampered(Question.Kind.ACCOUNTS, b -> { }, "\"kind\":\"account\"", "\"kind\":\"generic\"");
        refused(ErrorClass.INVALID_SOURCE_DATA, "midpoint.invalid-response");
        midpoint.instead = FakeMidpoint.tampered(Question.Kind.GROUPS, b -> { }, "\"intent\":\"group\"", "\"intent\":\"other\"");
        refused(ErrorClass.INVALID_SOURCE_DATA, "midpoint.invalid-response");
    }

    @Test
    void theDirectoryIsNoLongerInMidpoint() {
        midpoint.instead = (q, r) -> q.kind() == Question.Kind.ACCOUNTS ? new Response(404, MARKER.getBytes(), OptionalLong.empty(), Duration.ZERO) : r;
        refused(ErrorClass.CONFIGURATION, "midpoint.directory-resource-not-found");
    }

    @Test
    @DisplayName("An identifier in the directory that is no GUID is not recorded: such an account is that of nobody in the directory")
    void anotherIdentifier() throws Exception {
        for (String other : List.of("cn=ada,dc=example", adaGuid + "0", adaGuid.replace("-", ""))) {
            midpoint.shadows.get("ada").put("primaryIdentifierValue", other);
            assertThat(run().facts(shadow("ada"))).as(other).isEqualTo(Map.of("exists", "true", "administrative_status", "enabled"));
        }
    }

    @Test
    @DisplayName("A role whose name has translations is read as any other, and they are not recorded")
    void aTranslatedRole() throws Exception {
        midpoint.roles.get("sales").put("name", map("@ns", "types-3", "orig", "Sales", "norm", "sales", "lang", map("it", MARKER)));
        Run r = run();
        assertThat(r.codes()).isEmpty();
        assertThat(r.facts(role("sales"))).containsEntry("name", "Sales");
        assertThat(r.objects().stream().map(o -> o.facts().values()).toList().toString()).doesNotContain(MARKER);
    }

    @Test
    @DisplayName("A record that can't be kept is rejected whole and said, and the rest is reported")
    void rejected() throws Exception {
        midpoint.roles.get("sales").put("name", "sa\u0007les");
        midpoint.people.get("ada").put("employeeNumber", "1\u0007");
        Run r = run();
        assertThat(r.codes()).containsExactly("midpoint.invalid-record");
        assertThat(r.partial()).containsAll(PEOPLE_LIST).contains("role", "projects-to").doesNotContain("account", "directory-group");
        assertThat(r.fuzzy()).isEmpty();
        assertThat(r.objects()).noneMatch(o -> o.object().nativeId().value().equals(person("ada")));
        assertThat(r.links(HAS_ACCOUNT)).hasSize(2);
        assertThat(r.links(PROJECTS_TO)).hasSize(1);
    }

    @Test
    void anAssignmentWithoutANumber() throws Exception {
        midpoint.people.get("carla").put("assignment", map("targetRef", reference(role("sales"), "RoleType", "default")));
        Run r = run();
        assertThat(r.partial()).isEqualTo(Set.of("assignment", "has-assignment", "gives"));
    }

    // --- Limits and settings --------------------------------------------------------------------

    @Test
    @DisplayName("Limits refuse the run, one before they are passed they don't")
    void limits() throws Exception {
        int requests = 2 * firstReading();
        Run all = run();
        int observations = all.objects().size() + all.relationships().size();
        assertThat(run("max-requests", "" + requests, "max-observations", "" + observations).clean()).isTrue();
        refused(ErrorClass.LIMIT_EXCEEDED, "midpoint.too-many-requests", "max-requests", "" + (requests - 1));
        refused(ErrorClass.LIMIT_EXCEEDED, "midpoint.too-many-observations", "max-observations", "" + (observations - 1));
    }

    @ParameterizedTest
    @CsvSource({"directory-resource, the-directory, setting.invalid-directory-resource", "instance-identity, abc, setting.invalid-instance-identity",
            "page-size, 0, setting.invalid-page-size", "page-size, 1001, setting.invalid-page-size", "max-requests, x, setting.invalid-max-requests",
            "max-observations, 0, setting.invalid-max-observations"})
    void settings(String name, String value, String code) {
        refused(ErrorClass.CONFIGURATION, code, name, value);
        assertThat(midpoint.asked).isEmpty();
    }

    @Test
    void health() throws Exception {
        assertThat(connector(Map.of()).health().status()).isEqualTo(HealthStatus.UP);
        midpoint.instead = (q, r) -> new Response(401, new byte[0], OptionalLong.empty(), Duration.ZERO);
        assertThat(connector(Map.of()).health()).satisfies(h -> assertThat(h.status()).isEqualTo(HealthStatus.DOWN));
    }

    // --- What it asks ---------------------------------------------------------------------------

    @Test
    @DisplayName("Six kinds of question and no other address: accounts only from midPoint's own database")
    void questions() throws Exception {
        run();
        assertThat(midpoint.asked.stream().map(q -> q.method() + " " + q.path()).collect(Collectors.toSet())).containsExactlyInAnyOrder(
                "GET /midpoint/ws/rest/self", "POST /midpoint/ws/rest/users/search?returnTotalCount=true",
                "POST /midpoint/ws/rest/roles/search?returnTotalCount=true", "POST /midpoint/ws/rest/shadows/search?returnTotalCount=true&options=noFetch");
        assertThat(midpoint.asked).extracting(q -> q.body().orElse("")).allMatch(b -> b.isEmpty() || b.contains("\"paging\""))
                .contains("{\"query\":{\"paging\":{\"orderBy\":\"name\",\"offset\":2,\"maxSize\":2}}}");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> Question.role("x\") or name = \"y")).isInstanceOf(IllegalArgumentException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> Question.accounts("x\") or (\"", 0, 1)).isInstanceOf(IllegalArgumentException.class);
    }
}
