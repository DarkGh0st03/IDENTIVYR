package io.identivyr.app.readplane.connector.keycloak;

import static io.identivyr.app.readplane.connector.keycloak.FakeRealm.MARKER;
import static io.identivyr.app.readplane.connector.keycloak.KeycloakConnector.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorConformance;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ConnectorInstanceId;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.HealthStatus;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.Coverage;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.ObjectObservation;
import io.identivyr.observation.ObservedType;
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
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The Keycloak connector against a realm in memory: what it reports, what it refuses, and what it never asks for or keeps. */
class KeycloakConnectorTest {

    private static final String GUID = "11111111-2222-4333-8444-555555555555";
    private final FakeRealm realm = new FakeRealm();
    private String anna;
    private String bruno;

    @BeforeEach
    void corporateRealm() {
        anna = realm.user("anna");
        bruno = realm.user("bruno@corp.example");
        realm.group("engineering", null);
        realm.group("platform", realm.groups.keySet().iterator().next());
        realm.group("empty", null);
        realm.realmRole("employee");
        realm.realmRole("manager");
        realm.realmRole("with/slash and space");
        realm.client("payroll");
        realm.clientRole("payroll", "pay-reader");
        realm.clientRole("payroll", "pay-auditor");
        realm.join("anna", "/engineering/platform");
        realm.grant("anna", "with/slash and space");
        realm.grant("anna", "pay-reader");
        realm.grant("/engineering", "employee");
        realm.grant("/engineering", "pay-auditor");
        realm.include("manager", "employee", "pay-reader");
        realm.include("pay-auditor", "pay-reader");
        realm.provider("partner", "oidc", Map.of("issuer", "https://login.partner.example", "authorizationUrl",
                "https://login.partner.example/authorize?hint=" + MARKER, "validateSignature", "false"));
        realm.linked.put(anna, Set.of("partner"));
    }

    // --- Running --------------------------------------------------------------------------------

    private static ConnectorConfiguration configuration(Map<String, String> more) {
        Map<String, String> settings = new HashMap<>(Map.of("server", "https://keycloak.test", "realm", "corp", "client-id", FakeRealm.READER,
                "ca-file", "/unused", "page-size", "3", "read-clients", "true", "read-trusts", "true", "read-accounts", "true"));
        settings.putAll(more);
        return new ConnectorConfiguration(new ConnectorInstanceId("kc-1"), new SourceSystemKey("corp-keycloak"), settings);
    }

    private KeycloakConnector connector(Map<String, String> more) throws ConnectorException {
        return new KeycloakConnector(configuration(more), Clock.systemUTC(), realm, Duration.ZERO);
    }

    private record Run(DiscoveryResult result, List<ObjectObservation> objects, List<RelationshipObservation> relationships) {

        Coverage of(ObservedType type) {
            return result.coverage().stream().filter(c -> c.type().equals(type)).findFirst().orElseThrow();
        }

        Map<String, String> facts(String id) {
            return objects.stream().filter(o -> o.object().nativeId().value().equals(id)).findFirst().orElseThrow().facts().values();
        }

        Set<String> links(RelationshipType type) {
            Set<String> out = new HashSet<>();
            relationships.stream().filter(r -> r.type().equals(type)).forEach(r -> out.add(r.from().nativeId().value() + ">" + r.to().nativeId().value()));
            return out;
        }

        Set<String> codes() {
            Set<String> out = new HashSet<>();
            result.problems().forEach(p -> out.add(p.code()));
            return out;
        }

        Set<String> having(CoverageStatus status) {
            Set<String> out = new HashSet<>();
            result.coverage().stream().filter(c -> c.status() == status).forEach(c -> out.add(c.type().value().substring("keycloak.".length())));
            return out;
        }

        Set<String> fuzzy() {
            Set<String> out = new HashSet<>();
            result.coverage().stream().filter(c -> c.consistency() == ConsistencyClass.FUZZY)
                    .forEach(c -> out.add(c.type().value().substring("keycloak.".length())));
            return out;
        }

        boolean clean() {
            return having(CoverageStatus.COMPLETE).size() == result.coverage().size() && fuzzy().isEmpty() && result.problems().isEmpty();
        }
    }

    private Run run(String... settings) throws ConnectorException {
        Map<String, String> more = new HashMap<>();
        for (int i = 0; i < settings.length; i += 2) {
            more.put(settings[i], settings[i + 1]);
        }
        List<ObjectObservation> objects = new ArrayList<>();
        List<RelationshipObservation> relationships = new ArrayList<>();
        DiscoveryResult result = connector(more).discoverFull(new DiscoveryRequest(RunId.random(), Instant.now().plusSeconds(60)),
                sink(objects, relationships));
        return new Run(result, objects, relationships);
    }

    private static ObservationSink sink(List<ObjectObservation> objects, List<RelationshipObservation> relationships) {
        return new ObservationSink() {
            @Override
            public void object(ObjectObservation o) {
                objects.add(o);
            }

            @Override
            public void relationship(RelationshipObservation r) {
                relationships.add(r);
            }
        };
    }

    private void refused(ErrorClass errorClass, String code, String... settings) {
        ConnectorException e = catchThrowableOfType(ConnectorException.class, () -> run(settings));
        assertThat(e).as(code).isNotNull();
        assertThat(e.code()).isEqualTo(code);
        assertThat(e.errorClass()).isEqualTo(errorClass);
        assertThat(String.valueOf(e.getMessage())).doesNotContain(MARKER);
    }

    /** Refused before any list of accounts, groups or clients was asked for. */
    private void refusedFirst(ErrorClass errorClass, String code, String... settings) {
        refused(errorClass, code, settings);
        assertThat(realm.requests).noneMatch(r -> r.contains("/clients?first=") || r.contains("corp/groups?")
                || r.contains("createdAfter=0&first="));
    }

    private String id(String kind, String name) {
        return FakeRealm.id(kind.equals("role") ? realm.roles : kind.equals("client") ? realm.clients : kind.equals("group") ? realm.groups : realm.users,
                kind.equals("client") ? "clientId" : kind.equals("user") ? "username" : "name", name);
    }

    // --- A whole realm --------------------------------------------------------------------------

    @Test
    @DisplayName("The connector keeps its contract, whatever it is asked to read")
    void conforms() throws Exception {
        for (String clients : List.of("true", "false")) {
            for (String others : List.of("true true", "true false", "false false")) {
                Map<String, String> more = Map.of("read-clients", clients, "read-trusts", others.split(" ")[0], "read-accounts", others.split(" ")[1]);
                assertThat(ConnectorConformance.check(connector(more), configuration(more))).as(more.toString()).isEmpty();
            }
        }
    }

    @Test
    @DisplayName("A quiet realm: every entry complete and bracketed, the realm identified by its id and its issuer")
    void quiet() throws Exception {
        Run r = run();
        assertThat(r.clean()).isTrue();
        assertThat(r.result().coverage()).hasSize(19).allMatch(c -> c.consistency() == ConsistencyClass.BRACKETED);
        assertThat(r.result().sourceIdentity().orElseThrow()).matches(FakeRealm.ID + ":[0-9a-f]{32}");
        assertThat(r.objects()).allMatch(o -> o.uncertainties().isEmpty());
        assertThat(r.relationships()).allMatch(o -> o.uncertainties().isEmpty());
        assertThat(r.facts(FakeRealm.ID)).isEqualTo(Map.of("name", "corp", "issuer", FakeRealm.ISSUER));
    }

    @Test
    @DisplayName("Assignments, memberships and what roles contain are the direct ones, each once")
    void links() throws Exception {
        Run r = run();
        String engineering = id("group", "engineering");
        assertThat(r.links(MEMBER_OF)).containsExactly(anna + ">" + id("group", "platform"));
        assertThat(r.links(SUBGROUP_OF)).containsExactly(id("group", "platform") + ">" + engineering);
        assertThat(r.links(HAS_REALM_ROLE)).containsExactlyInAnyOrder(anna + ">" + id("role", "with/slash and space"), engineering + ">" + id("role", "employee"));
        assertThat(r.links(HAS_CLIENT_ROLE)).contains(anna + ">" + id("role", "pay-reader"), engineering + ">" + id("role", "pay-auditor"),
                id("user", "service-account-reader") + ">" + id("role", "view-users")).hasSize(6);
        assertThat(r.links(INCLUDES_REALM_ROLE)).containsExactly(id("role", "manager") + ">" + id("role", "employee"));
        assertThat(r.links(INCLUDES_CLIENT_ROLE)).contains(id("role", "manager") + ">" + id("role", "pay-reader"),
                id("role", "pay-auditor") + ">" + id("role", "pay-reader")).hasSize(5);
        assertThat(r.links(ROLE_OF_CLIENT)).hasSize(11).contains(id("role", "pay-reader") + ">" + id("client", "payroll"));
        String partner = realm.providers.keySet().iterator().next();
        assertThat(r.links(TRUSTS_PROVIDER)).containsExactly(FakeRealm.ID + ">" + partner);
        assertThat(r.links(LINKED_TO_PROVIDER)).containsExactly(anna + ">" + partner);
    }

    @Test
    @DisplayName("Facts are the listed ones: no name, surname, address, attribute, description or secret is in anything reported")
    void onlyListedFacts() throws Exception {
        Run r = run();
        assertThat(r.objects().toString() + r.relationships() + r.result()).doesNotContain(MARKER);
        assertThat(r.facts(anna)).isEqualTo(Map.of("username", "anna", "enabled", "true", "created_at", "2025-12-17T19:33:20Z"));
        // Many realms use the email address as the name.
        assertThat(r.facts(bruno)).containsEntry("username_withheld", "true").doesNotContainKey("username");
        assertThat(r.toString()).doesNotContain("corp.example");
        assertThat(r.facts(realm.providers.keySet().iterator().next())).containsAllEntriesOf(Map.of("alias", "partner", "protocol", "oidc", "issuer",
                "https://login.partner.example", "sign_in_server", "https://login.partner.example", "validate_signature", "false", "configuration_read", "true"));
        assertThat(r.facts(id("client", "payroll"))).containsOnlyKeys("client_id", "enabled", "public_client", "bearer_only", "protocol", "authentication",
                "service_account", "standard_flow", "implicit_flow", "direct_grant", "full_scope");
    }

    @Test
    @DisplayName("Clients are read only if asked for; otherwise nothing about them is")
    void withoutClients() throws Exception {
        Run r = run("read-clients", "false");
        assertThat(r.clean()).isTrue();
        assertThat(r.result().coverage()).hasSize(14);
        assertThat(r.objects()).noneMatch(o -> o.object().type().equals(CLIENT) || o.object().type().equals(CLIENT_ROLE));
        assertThat(r.relationships()).noneMatch(x -> CLIENT_TYPES.contains(x.type()) || x.type().equals(HAS_CLIENT_ROLE));
        assertThat(realm.requests).noneMatch(x -> x.contains("/clients?first=") || x.matches(".*/clients/[^/]+/roles.*"));
    }

    @Test
    @DisplayName("Whom the realm trusts is read only if asked for, and accounts only if asked for too: until then no question about them is sent")
    void withoutTrustsOrAccounts() throws Exception {
        realm.imported("carla", directory(Map.of()), GUID);
        List<String> always = List.of("realm", "group", "realm-role", "subgroup-of", "includes-realm-role", "client", "client-role", "includes-client-role",
                "role-of-client");
        Run r = run("read-trusts", "false", "read-accounts", "false");
        assertThat(r.clean()).isTrue();
        assertThat(r.having(CoverageStatus.COMPLETE)).containsExactlyInAnyOrderElementsOf(always);
        assertThat(realm.requests).noneMatch(x -> x.contains("/components") || x.contains("/identity-provider"));
        noAccountAsked();
        Run trusts = run("read-accounts", "false");
        assertThat(trusts.clean()).isTrue();
        assertThat(trusts.having(CoverageStatus.COMPLETE)).hasSize(13).containsAll(always).contains("identity-provider", "user-federation",
                "trusts-identity-provider", "trusts-directory");
        noAccountAsked();
        for (Run each : List.of(r, trusts)) {
            assertThat(each.objects()).noneMatch(o -> o.object().type().equals(USER));
            assertThat(realm.requests).as("what groups have is not asked either").noneMatch(x -> x.contains("/groups/") && x.contains("/role-mappings"));
            assertThat(each.relationships()).noneMatch(x -> ACCOUNT_TYPES.contains(x.type()) || x.type().equals(HAS_CLIENT_ROLE));
        }
    }

    @Test
    @DisplayName("Nobody wrote the settings: neither clients nor trusts nor accounts")
    void byDefault() throws Exception {
        Map<String, String> settings = new HashMap<>(configuration(Map.of()).settings());
        settings.keySet().removeIf(k -> k.startsWith("read-"));
        KeycloakConnector byDefault = new KeycloakConnector(new ConnectorConfiguration(new ConnectorInstanceId("kc-1"), new SourceSystemKey("corp-keycloak"),
                settings), Clock.systemUTC(), realm, Duration.ZERO);
        assertThat(byDefault.boundary().types()).containsExactlyInAnyOrderElementsOf(REALM_TYPES);
    }

    @Test
    @DisplayName("Of a client's service account only the look of its name is said, and the question that could make one again does not exist")
    void serviceAccounts() throws Exception {
        realm.user("service-account-lookalike");
        Run r = run();
        assertThat(r.facts(id("user", "service-account-lookalike"))).containsEntry("service_account", "undetermined");
        assertThat(r.facts(id("user", "service-account-reader"))).containsEntry("service_account", "undetermined");
        assertThat(r.facts(anna)).doesNotContainKey("service_account");
        assertThat(r.facts(id("client", "reader"))).containsEntry("service_account", "true");
        assertThat(realm.requests).noneMatch(x -> x.contains("service-account-user"));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 2, 3, 4, 200})
    @DisplayName("The size of a page changes nothing in what is reported")
    void pages(int size) throws Exception {
        Run whole = run("page-size", "1000");
        Run paged = run("page-size", Integer.toString(size));
        assertThat(paged.clean()).isTrue();
        for (ObservedType t : paged.result().coverage().stream().map(Coverage::type).toList()) {
            assertThat(paged.of(t).observed()).as(t.value()).isEqualTo(whole.of(t).observed());
        }
        assertThat(paged.links(HAS_CLIENT_ROLE)).isEqualTo(whole.links(HAS_CLIENT_ROLE));
    }

    // --- What the reader may be -----------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"view-users", "view-realm", "view-clients"})
    void aMissingRight(String right) {
        realm.roleOf.get(id("user", "service-account-reader")).remove(id("role", right));
        refusedFirst(ErrorClass.AUTHORIZATION, "keycloak.rights-missing");
    }

    @Test
    @DisplayName("A right to change something stops the run, whichever way it comes")
    void aRightToWrite() {
        List<String> shown = List.of("view-users", "view-realm", "view-clients");
        List<Consumer<KeycloakConnectorTest>> ways = List.of(
                t -> t.realm.grant("service-account-reader", "manage-users"),
                t -> t.realm.include("view-users", "manage-users"),
                t -> t.realm.include("query-groups", "manage-clients"),
                t -> t.realm.grant("service-account-reader", "employee"),
                t -> t.realm.grant("service-account-reader", "pay-reader"),
                t -> t.realm.join("service-account-reader", "/empty"),
                t -> t.realm.tokenRealmRoles = List.of("admin"),
                // The client may not use these now, but the account has them.
                t -> {
                    t.realm.tokenRoles = shown;
                    t.realm.grant("service-account-reader", "manage-users");
                },
                t -> {
                    t.realm.tokenRoles = shown;
                    t.realm.include("view-users", "manage-users");
                },
                t -> {
                    t.realm.tokenRoles = shown;
                    t.realm.grant("service-account-reader", "employee");
                },
                t -> {
                    t.realm.tokenRoles = shown;
                    t.realm.grant("service-account-reader", "pay-reader");
                },
                // The token has one that the account, read a moment later, has lost.
                t -> t.realm.tokenRoles = List.of("view-users", "view-realm", "view-clients", "manage-events"),
                // A role of another client with the name of a permitted one.
                t -> t.realm.includes.get(t.id("role", "view-clients")).add(t.realm.clientRole("payroll", "query-users")));
        for (int i = 0; i < ways.size(); i++) {
            KeycloakConnectorTest t = new KeycloakConnectorTest();
            t.corporateRealm();
            ways.get(i).accept(t);
            t.refusedFirst(ErrorClass.AUTHORIZATION, "keycloak.identity-can-write");
        }
    }

    @Test
    @DisplayName("Rights that cannot be read, or an account that is not the reader's own: not proven")
    void ownAccountUnclear() {
        String reader = id("user", "service-account-reader");
        realm.tokenRoles = List.of("view-users", "view-realm", "view-clients");
        Set<String> held = realm.roleOf.remove(reader);
        refusedFirst(ErrorClass.AUTHORIZATION, "keycloak.rights-not-proven");
        realm.roleOf.put(reader, held);
        realm.bodies.put("/admin/realms/corp/users?briefRepresentation=true&createdAfter=0&exact=true", List.of(Map.of("id", anna)));
        refusedFirst(ErrorClass.AUTHORIZATION, "keycloak.rights-not-proven");
    }

    @Test
    @DisplayName("Clients that Keycloak leaves out of a page do not end their list")
    void shortPageOfClients() throws Exception {
        realm.client("another");
        realm.client("and-another");
        int all = run().objects().size();
        List<Map<String, Object>> clients = List.copyOf(realm.clients.values());
        // Pages of three: the first one holds two, because one could not be described.
        realm.bodies.put("/admin/realms/corp/clients?first=0&", clients.subList(0, 2));
        Run r = run("page-size", "3");
        assertThat(clients.subList(3, clients.size())).isNotEmpty().allSatisfy(c -> assertThat(r.facts((String) c.get("id"))).containsKey("client_id"));
        assertThat(r.objects().size()).isLessThan(all);
    }

    @ParameterizedTest
    @CsvSource({"user, manage", "group, manage", "group, manageMembers", "group, manageMembership", "client, manage", "client, configure"})
    @DisplayName("Keycloak says that the reader may change one account, group or client: refused; if it doesn't say, not proven")
    void manageableObject(String kind, String permission) {
        Map<String, Object> one = kind.equals("user") ? realm.users.get(anna) : kind.equals("group") ? realm.groups.get(id("group", "platform"))
                : realm.clients.get(id("client", "payroll"));
        @SuppressWarnings("unchecked")
        Map<String, Object> access = (Map<String, Object>) one.get("access");
        access.put(permission, true);
        refused(ErrorClass.AUTHORIZATION, "keycloak.identity-can-write");
        access.remove(permission);
        refused(ErrorClass.AUTHORIZATION, "keycloak.rights-not-proven");
    }

    @Test
    @DisplayName("Fine-grained permissions, in either version, stop the run before any list")
    void fineGrained() throws Exception {
        assertThat(run().clean()).isTrue();
        realm.requests.clear();
        realm.clients.get(id("client", "realm-management")).put("authorizationServicesEnabled", true);
        refusedFirst(ErrorClass.UNSUPPORTED, "keycloak.fine-grained-permissions");
        realm.clients.get(id("client", "realm-management")).put("authorizationServicesEnabled", false);
        assertThat(run().clean()).isTrue();
        realm.requests.clear();
        realm.client("admin-permissions");
        refusedFirst(ErrorClass.UNSUPPORTED, "keycloak.fine-grained-permissions");
    }

    @Test
    @DisplayName("A Keycloak without the client that says so: not proven")
    void noManagementClient() {
        realm.bodies.put("/admin/realms/corp/clients?clientId=realm-management", List.of());
        refusedFirst(ErrorClass.AUTHORIZATION, "keycloak.rights-not-proven");
        // An answer about another client says nothing of the one asked for.
        realm.bodies.put("/admin/realms/corp/clients?clientId=realm-management", List.of(Map.of("id", "x", "clientId", "payroll")));
        refusedFirst(ErrorClass.AUTHORIZATION, "keycloak.rights-not-proven");
        realm.bodies.clear();
        realm.bodies.put("/admin/realms/corp/clients?clientId=reader", List.of(Map.of("id", "x", "clientId", "payroll", "secret", "**********")));
        refusedFirst(ErrorClass.AUTHORIZATION, "keycloak.rights-not-proven");
    }

    @Test
    @DisplayName("A Keycloak that shows the reader's own secret, at any of the three addresses, is refused before any list")
    void secretsShown() {
        for (String address : List.of("/admin/realms/corp/clients?clientId=reader", "/realms/corp/clients-registrations/default/", "/admin/realms/corp/clients/")) {
            KeycloakConnectorTest t = new KeycloakConnectorTest();
            t.corporateRealm();
            t.realm.bodies.put(address, address.contains("clientId") ? List.of(Map.of("id", "x", "clientId", "reader", "secret", "**********", "attributes",
                    Map.of("copy", FakeRealm.SECRET))) : Map.of("secret", FakeRealm.SECRET));
            t.refusedFirst(ErrorClass.AUTHORIZATION, "keycloak.secrets-visible");
        }
        realm.masksOwnSecret = false;
        refusedFirst(ErrorClass.AUTHORIZATION, "keycloak.rights-not-proven");
    }

    @Test
    @DisplayName("A Keycloak that ignores the condition on the creation date would copy the directories' accounts: refused first")
    void oldKeycloak() {
        realm.knowsCreatedAfter = false;
        refusedFirst(ErrorClass.UNSUPPORTED, "keycloak.version-not-supported");
    }

    @Test
    void anotherIssuer() {
        realm.issuer = "https://keycloak.test/realms/other";
        refusedFirst(ErrorClass.CONFIGURATION, "keycloak.other-issuer");
    }

    // --- Two readings ---------------------------------------------------------------------------

    /** Changes the realm once, when the second reading starts: at its own sign-in. */
    private void betweenReadings(Runnable change) {
        realm.signIns = 0;
        realm.after = () -> {
            if (realm.signIns == 2) {
                realm.after = () -> { };
                change.run();
            }
        };
    }

    @Test
    @DisplayName("The second reading starts after the first has ended, with a token of its own")
    void readings() throws Exception {
        run();
        int second = realm.requests.lastIndexOf("POST token");
        assertThat(realm.signIns).isEqualTo(2);
        List<String> first = realm.requests.subList(0, second);
        assertThat(realm.requests.subList(second, realm.requests.size())).isEqualTo(first);
    }

    @Test
    @DisplayName("What differs between the readings is fuzzy, and only that: a new account, a renamed group, a lost role, a changed fact")
    void changes() throws Exception {
        betweenReadings(() -> realm.user("late"));
        assertThat(run().fuzzy()).containsExactly("user");
        betweenReadings(() -> realm.groups.get(id("group", "empty")).put("name", "renamed"));
        assertThat(run().fuzzy()).containsExactly("group");
        betweenReadings(() -> realm.roleOf.get(anna).remove(id("role", "with/slash and space")));
        Run r = run();
        assertThat(r.fuzzy()).containsExactly("has-realm-role");
        assertThat(r.relationships()).allMatch(x -> x.type().equals(HAS_REALM_ROLE) == x.uncertainties().contains(Uncertainty.CONCURRENT_CHANGE_POSSIBLE));
        betweenReadings(() -> realm.users.get(anna).put("enabled", false));
        assertThat(run().fuzzy()).containsExactly("user");
        betweenReadings(() -> realm.users.get(anna).put("email", "another"));
        assertThat(run().fuzzy()).as("what is not collected is not compared").isEmpty();
        realm.roleOf.get(anna).add(id("role", "employee"));
        betweenReadings(() -> {
            realm.roleOf.get(anna).remove(id("role", "employee"));
            realm.roleOf.get(anna).add(id("role", "manager"));
        });
        assertThat(run().fuzzy()).as("as many as before, but others").containsExactly("has-realm-role");
    }

    @Test
    @DisplayName("A problem that only one reading met makes the type fuzzy too")
    void problemsDiffer() throws Exception {
        betweenReadings(() -> realm.status.put("/admin/realms/corp/groups/" + id("group", "empty") + "/role-mappings", 404));
        assertThat(run().fuzzy()).containsExactlyInAnyOrder("has-realm-role", "has-client-role");
    }

    @Test
    @DisplayName("The same identifier twice in one reading: the list moved under its pages")
    void moved() throws Exception {
        realm.bodies.put("/admin/realms/corp/users/count", 4);
        realm.bodies.put("/admin/realms/corp/users?briefRepresentation=true&createdAfter=0&first=3", List.of(realm.users.get(anna)));
        realm.user("fourth");
        Run r = run();
        assertThat(r.fuzzy()).contains("user");
        assertThat(r.objects().stream().filter(o -> o.object().nativeId().value().equals(anna))).hasSize(1);
        // Only in the first reading, and the second one finds just the accounts that the first had: they still don't agree.
        betweenReadings(() -> {
            realm.bodies.put("/admin/realms/corp/users/count", 3);
            realm.bodies.remove("/admin/realms/corp/users?briefRepresentation=true&createdAfter=0&first=3");
        });
        assertThat(run().fuzzy()).containsExactly("user");
    }

    @Test
    @DisplayName("A record that comes twice in the second reading does not hide one that is missing")
    void twiceHidesMissing() throws Exception {
        for (String n : List.of("m1", "m2", "m3", "m4")) {
            realm.user(n);
            realm.join(n, "/engineering");
        }
        String group = id("group", "engineering");
        String gone = id("user", "m4");
        betweenReadings(() -> {
            // m4 left the group; an account that joined in the meantime pushed m3 onto the next page too.
            realm.memberOf.get(gone).clear();
            realm.bodies.put("/admin/realms/corp/groups/" + group + "/members?briefRepresentation=true&first=3", List.of(realm.users.get(id("user", "m3"))));
        });
        Run r = run();
        assertThat(r.links(MEMBER_OF)).contains(gone + ">" + group);
        assertThat(r.fuzzy()).containsExactly("member-of");
    }

    @Test
    @DisplayName("The realm made again between the readings is not one realm: no result")
    void realmReplaced() {
        betweenReadings(() -> realm.realmId = "0f0e0d0c-0000-4000-8000-000000000002");
        refused(ErrorClass.INVALID_SOURCE_DATA, "keycloak.realm-changed");
    }

    @Test
    @DisplayName("Rights are checked in the second reading too")
    void rightsChange() {
        betweenReadings(() -> realm.grant("service-account-reader", "manage-users"));
        refused(ErrorClass.AUTHORIZATION, "keycloak.identity-can-write");
    }

    // --- Identity -------------------------------------------------------------------------------

    @Test
    @DisplayName("The identity depends on the realm's id and on its issuer, and a pinned one is checked before any list")
    void identity() throws Exception {
        String identity = run().result().sourceIdentity().orElseThrow();
        assertThat(run("realm-identity", identity).clean()).isTrue();
        realm.issuer = "https://copy.test/realms/corp";
        assertThat(run().result().sourceIdentity().orElseThrow()).startsWith(FakeRealm.ID + ":").isNotEqualTo(identity);
        realm.signIns = 0;
        realm.requests.clear();
        refusedFirst(ErrorClass.CONFIGURATION, "keycloak.realm-mismatch", "realm-identity", identity);
        assertThat(realm.signIns).isEqualTo(1);
        realm.issuer = FakeRealm.ISSUER;
        realm.realmId = "0f0e0d0c-0000-4000-8000-000000000002";
        refused(ErrorClass.CONFIGURATION, "keycloak.realm-mismatch", "realm-identity", identity);
    }

    // --- Incomplete -----------------------------------------------------------------------------

    @Test
    @DisplayName("Pages of two with a whole page of accounts gone from their directory: the ones after it are read, and nothing is concluded")
    void accountsLeftOut() throws Exception {
        List<String> gone = List.of(realm.user("gone-1"), realm.user("gone-2"));
        if (realm.users.size() % 2 == 1) {
            // The two must fill one page: accounts before them are an even number.
            realm.users.keySet().removeAll(gone);
            realm.user("filler");
            gone = List.of(realm.user("gone-1"), realm.user("gone-2"));
        }
        String last = realm.user("last");
        realm.left.addAll(gone);
        Run r = run("page-size", "2");
        assertThat(r.facts(last)).containsEntry("username", "last");
        assertThat(realm.users.size() % 2).as("the two filled one page, and one account came after it").isEqualTo(1);
        assertThat(r.having(CoverageStatus.PARTIAL)).containsExactlyInAnyOrder("user", "from-directory", "linked-to-identity-provider", "member-of",
                "has-realm-role", "has-client-role");
        assertThat(r.codes()).containsExactly("keycloak.accounts-left-out");
        assertThat(run("page-size", "2", "read-clients", "false").having(CoverageStatus.PARTIAL)).hasSize(5).doesNotContain("has-client-role");
    }

    @Test
    @DisplayName("More accounts than Keycloak counts are not complete either")
    void moreThanCounted() throws Exception {
        realm.bodies.put("/admin/realms/corp/users/count", 2);
        assertThat(run().having(CoverageStatus.PARTIAL)).contains("user");
        realm.bodies.put("/admin/realms/corp/users/count", "many");
        refused(ErrorClass.INVALID_SOURCE_DATA, "keycloak.invalid-response");
    }

    @Test
    @DisplayName("Without the right to see identity providers: partial for them alone, with the reason")
    void providersForbidden() throws Exception {
        realm.status.put("/admin/realms/corp/identity-provider", 403);
        Run r = run();
        assertThat(r.having(CoverageStatus.PARTIAL)).containsExactlyInAnyOrder("identity-provider", "trusts-identity-provider", "linked-to-identity-provider");
        assertThat(r.result().problems()).allMatch(p -> p.errorClass() == ErrorClass.AUTHORIZATION).extracting(Problem::code)
                .containsOnly("keycloak.unreadable.identity-providers");
        // Links to accounts were not asked for: nothing is said of them, not even that they are missing.
        assertThat(run("read-accounts", "false").result().problems()).hasSize(2).noneMatch(p -> p.toString().contains("linked-to"));
    }

    @Test
    @DisplayName("A SAML provider: its entity is its issuer")
    void samlProvider() throws Exception {
        String id = realm.provider("supplier", "saml", Map.of("idpEntityId", "https://sso.supplier.example/metadata", "singleSignOnServiceUrl",
                "https://sso.supplier.example/sso?x=" + MARKER));
        assertThat(run().facts(id)).containsEntry("issuer", "https://sso.supplier.example/metadata").containsEntry("sign_in_server", "https://sso.supplier.example");
    }

    @Test
    @DisplayName("A provider of a type the connector doesn't know: its configuration is not asked for, and it is reported without")
    void unknownProvider() throws Exception {
        String id = realm.provider("own", "own-type", Map.of("token", MARKER));
        Run r = run();
        assertThat(r.clean()).isTrue();
        assertThat(realm.asked("/instances/own")).isZero();
        assertThat(r.facts(id)).isEqualTo(Map.of("alias", "own", "protocol", "own-type", "enabled", "true", "configuration_read", "false"));
    }

    @ParameterizedTest
    @MethodSource("vanished")
    @DisplayName("Something that goes away while it is read, or cannot be read, leaves its entries partial; the rest is reported")
    void unreadable(String kind, String address, List<String> partial, String code) throws Exception {
        String of = kind.isEmpty() ? "" : id(kind, address.substring(0, address.indexOf('|')));
        realm.status.put(address.substring(address.indexOf('|') + 1).replace("ID", of), 404);
        Run r = run();
        assertThat(r.having(CoverageStatus.PARTIAL)).containsExactlyInAnyOrderElementsOf(partial);
        assertThat(r.codes()).containsExactly(code);
        assertThat(r.fuzzy()).isEmpty();
    }

    static List<Arguments> vanished() {
        String a = "/admin/realms/corp";
        return List.of(
                Arguments.of("group", "empty|" + a + "/groups/ID/members", List.of("member-of"), "keycloak.unreadable.group-members"),
                Arguments.of("group", "empty|" + a + "/groups/ID/children", List.of("group", "subgroup-of"), "keycloak.unreadable.group"),
                Arguments.of("group", "empty|" + a + "/groups/ID/role-mappings", List.of("has-realm-role", "has-client-role"),
                        "keycloak.unreadable.group-roles"),
                Arguments.of("role", "manager|" + a + "/roles-by-id/ID", List.of("includes-realm-role", "includes-client-role"),
                        "keycloak.unreadable.composite"),
                Arguments.of("", "|" + a + "/roles/employee/users", List.of("has-realm-role"), "keycloak.unreadable.role-users"),
                Arguments.of("client", "payroll|" + a + "/clients/ID/roles/pay-reader/users", List.of("has-client-role"),
                        "keycloak.unreadable.role-users"),
                Arguments.of("client", "payroll|" + a + "/clients/ID/roles", List.of("client-role", "role-of-client", "has-client-role"),
                        "keycloak.unreadable.client-roles"),
                Arguments.of("", "|" + a + "/identity-provider/instances/partner", List.of("identity-provider"),
                        "keycloak.unreadable.identity-provider"));
    }

    @Test
    @DisplayName("A record that cannot be recorded is counted, not dropped in silence")
    void invalidRecord() throws Exception {
        realm.users.get(anna).put("username", "an\u0000na");
        Run r = run();
        assertThat(r.having(CoverageStatus.PARTIAL)).containsExactly("user");
        assertThat(r.codes()).containsExactly("keycloak.invalid-record");
        assertThat(r.relationships()).filteredOn(x -> x.from().nativeId().value().equals(anna)).isNotEmpty()
                .allMatch(x -> x.uncertainties().contains(Uncertainty.UNRESOLVED_REFERENCE));
    }

    // --- Directories ----------------------------------------------------------------------------

    private String directory(Map<String, String> more) {
        Map<String, String> config = new HashMap<>(Map.of("enabled", "true", "vendor", "ad", "editMode", "READ_ONLY", "importEnabled", "true",
                "connectionUrl", "ldaps://reader:" + MARKER + "@dc1.corp.example:636/x?y ldaps://dc2.corp.example", "usersDn", "OU=People,DC=corp,DC=example",
                "uuidLDAPAttribute", "objectGUID", "removeInvalidUsersEnabled", "false"));
        config.putAll(more);
        return realm.federation("directory", "ldap", config);
    }

    @Test
    @DisplayName("A directory, its servers without credentials, and its accounts by the identifier Keycloak keeps of them")
    void directoryAccounts() throws Exception {
        String federation = directory(Map.of());
        realm.mapper(federation, "group-ldap-mapper", "IMPORT");
        realm.mapper(federation, "msad-user-account-control-mapper", null);
        String carla = realm.imported("carla", federation, GUID.toUpperCase());
        Run r = run();
        assertThat(r.clean()).isTrue();
        assertThat(r.facts(federation)).containsEntry("servers", "ldaps://dc1.corp.example:636 ldaps://dc2.corp.example").containsEntry("vendor", "ad");
        assertThat(r.facts(carla)).containsEntry("directory_object_guid", GUID);
        assertThat(r.links(FROM_DIRECTORY)).containsExactly(carla + ">" + federation);
        assertThat(r.links(TRUSTS_DIRECTORY)).containsExactly(FakeRealm.ID + ">" + federation);
        assertThat(r.objects().toString()).doesNotContain(MARKER);
    }

    @Test
    @DisplayName("An identifier is a directory's only if the directory is an Active Directory read by objectGUID, and it looks like one")
    void otherIdentifiers() throws Exception {
        String other = directory(Map.of("vendor", "other"));
        String uid = directory(Map.of("uuidLDAPAttribute", "uid"));
        String ad = directory(Map.of());
        List<String> accounts = List.of(realm.imported("one", other, GUID), realm.imported("two", uid, GUID), realm.imported("three", ad, "three"));
        Run r = run();
        for (String a : accounts) {
            assertThat(r.facts(a)).doesNotContainKey("directory_object_guid");
        }
    }

    @ParameterizedTest
    @CsvSource({"group-ldap-mapper, LDAP_ONLY, member-of, /members", "group-ldap-mapper, READ_ONLY, member-of, /members",
            "role-ldap-mapper, LDAP_ONLY, has-realm-role has-client-role, /users?briefRepresentation=true&first",
            "own-mapper, , member-of has-realm-role has-client-role, /members"})
    @DisplayName("A mapper that makes Keycloak ask the directory: the question that would copy accounts is not asked, and the entry is partial")
    void mappers(String type, String mode, String partial, String never) throws Exception {
        realm.mapper(directory(Map.of()), type, mode);
        Run r = run();
        assertThat(r.having(CoverageStatus.PARTIAL)).containsExactlyInAnyOrder(partial.split(" "));
        assertThat(realm.requests).noneMatch(x -> x.contains(never));
        assertThat(r.links(HAS_REALM_ROLE)).as("what groups have is not asked of the directory").contains(id("group", "engineering") + ">" + id("role", "employee"));
    }

    @ParameterizedTest
    @CsvSource({"hardcoded-ldap-group-mapper, member-of", "hardcoded-ldap-role-mapper, has-realm-role has-client-role"})
    @DisplayName("A group or role that a mapper gives to everybody is in no list of members: partial")
    void hardcoded(String type, String partial) throws Exception {
        realm.mapper(directory(Map.of()), type, null);
        assertThat(run().having(CoverageStatus.PARTIAL)).containsExactlyInAnyOrder(partial.split(" "));
    }

    @Test
    @DisplayName("A directory that is off asks nothing of anybody; one that keeps its accounts to itself, or of an unknown kind, leaves them partial")
    void storesOfAccounts() throws Exception {
        realm.mapper(directory(Map.of("enabled", "false")), "group-ldap-mapper", "LDAP_ONLY");
        assertThat(run().clean()).isTrue();
        String store = directory(Map.of("importEnabled", "false"));
        Run r = run();
        assertThat(r.having(CoverageStatus.PARTIAL)).containsExactly("user");
        assertThat(r.codes()).containsExactly("keycloak.accounts-not-stored");
        realm.federations.remove(store);
        realm.users.get(anna).put("id", "f:x:" + MARKER);
        r = run();
        assertThat(r.having(CoverageStatus.PARTIAL)).as("one in the list of accounts itself").containsExactly("user");
        assertThat(r.codes()).containsExactly("keycloak.accounts-not-stored");
        assertThat(r.toString()).doesNotContain(MARKER);
    }

    /** No question whose answer holds an account of the realm, other than the reader's own. */
    private void noAccountAsked() {
        assertThat(realm.requests).noneMatch(x -> x.contains("createdAfter=0&first=") || x.contains("idpAlias") || x.contains("/members")
                || x.matches(".*/roles/[^/]+/users.*") || x.contains("/users/count"));
    }

    @ParameterizedTest
    @CsvSource({"true, ldap, keycloak.directory-deletes-accounts", ", ldap, keycloak.directory-deletes-accounts", "false, own-store, keycloak.unknown-user-store"})
    @DisplayName("Reading accounts could delete them, or do what nobody knows: none is asked for, nothing is concluded, and the rest is read")
    void accountsNotRead(String deletes, String type, String code) throws Exception {
        directory(Map.of());
        String federation = realm.federation("second", type, deletes == null ? Map.of() : Map.of("removeInvalidUsersEnabled", deletes));
        realm.mapper(federation, "group-ldap-mapper", "LDAP_ONLY");
        Run r = run();
        noAccountAsked();
        assertThat(r.codes()).containsExactly(code);
        assertThat(r.having(CoverageStatus.PARTIAL)).containsExactlyInAnyOrder("user", "from-directory", "linked-to-identity-provider", "member-of",
                "has-realm-role", "has-client-role");
        assertThat(r.fuzzy()).isEmpty();
        assertThat(r.links(TRUSTS_DIRECTORY)).hasSize(2);
        assertThat(r.links(TRUSTS_PROVIDER)).hasSize(1);
        assertThat(r.facts(federation)).containsEntry("deletes_missing_accounts", Boolean.toString(!"false".equals(deletes)));
        assertThat(r.links(HAS_REALM_ROLE)).as("what groups have").containsExactly(id("group", "engineering") + ">" + id("role", "employee"));
        // The same store turned off: Keycloak asks it nothing.
        realm.federations.values().forEach(f -> f.put("config", Map.of("enabled", List.of("false"))));
        assertThat(run().clean()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"removeInvalidUsersEnabled", "enabled", "new"})
    @DisplayName("Directories are looked at before the first account and again after the last: changed in between, no result")
    void directoriesChange(String what) {
        String federation = directory(Map.of("enabled", what.equals("enabled") ? "false" : "true"));
        realm.after = () -> {
            if (!realm.requests.getLast().contains("/users/count")) {
                return;
            }
            realm.after = () -> { };
            if (what.equals("new")) {
                realm.federation("another", "ldap", Map.of("removeInvalidUsersEnabled", "false"));
            } else {
                @SuppressWarnings("unchecked")
                Map<String, Object> config = (Map<String, Object>) realm.federations.get(federation).get("config");
                config.put(what, List.of("true"));
            }
        };
        refused(ErrorClass.INVALID_SOURCE_DATA, "keycloak.directories-changed");
    }

    @Test
    @DisplayName("The same directories in another order have not changed")
    void directoriesReordered() throws Exception {
        String first = directory(Map.of());
        realm.federation("second", "ldap", Map.of("removeInvalidUsersEnabled", "false"));
        realm.after = () -> {
            if (realm.requests.getLast().contains("/users/count")) {
                realm.federations.put(first, realm.federations.remove(first));
            }
        };
        assertThat(run().clean()).isTrue();
    }

    @Test
    @DisplayName("A member that lives in another store is counted, and its identifier, which holds a name, is not reported")
    void storedElsewhere() throws Exception {
        realm.bodies.put("/admin/realms/corp/groups/" + id("group", "empty") + "/members", List.of(Map.of("id", "f:x:" + MARKER)));
        Run r = run();
        assertThat(r.having(CoverageStatus.PARTIAL)).containsExactly("member-of");
        assertThat(r.toString()).doesNotContain(MARKER);
    }

    // --- Limits, failures and settings ----------------------------------------------------------

    @Test
    @DisplayName("Limits refuse; they never cut")
    void limits() throws Exception {
        Run r = run();
        int records = r.objects().size() + r.relationships().size();
        int requests = realm.requests.size();
        assertThat(run("max-observations", Integer.toString(records)).clean()).isTrue();
        refused(ErrorClass.LIMIT_EXCEEDED, "keycloak.too-many-observations", "max-observations", Integer.toString(records - 1));
        assertThat(run("max-requests", Integer.toString(requests)).clean()).as("for both readings together").isTrue();
        refused(ErrorClass.LIMIT_EXCEEDED, "keycloak.too-many-requests", "max-requests", Integer.toString(requests - 1));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/users?", "/groups?", "/roles?", "/clients?first", "/components?"})
    @DisplayName("A list refused, or answered with something else, is no empty list")
    void listsRefused(String address) {
        realm.status.put("/admin/realms/corp" + address, 403);
        refused(ErrorClass.AUTHORIZATION, "keycloak.forbidden");
        realm.status.clear();
        realm.bodies.put("/admin/realms/corp" + address, FakeRealm.raw("<html>" + MARKER));
        refused(ErrorClass.INVALID_SOURCE_DATA, "keycloak.invalid-response");
        realm.bodies.clear();
        realm.status.put("/admin/realms/corp" + address, 302);
        refused(ErrorClass.INVALID_SOURCE_DATA, "keycloak.unexpected-status");
    }

    @Test
    @DisplayName("A token about to expire is asked for again; one refused is asked for once more, and then the run stops")
    void tokens() throws Exception {
        realm.tokenSeconds = 20;
        assertThat(run().clean()).isTrue();
        assertThat(realm.signIns).isGreaterThan(10);
        realm.tokenSeconds = 300;
        realm.signIns = 0;
        realm.status.put("/admin/realms/corp/groups?", 401);
        refused(ErrorClass.AUTHENTICATION, "keycloak.unauthenticated");
        assertThat(realm.signIns).isEqualTo(2);
    }

    @ParameterizedTest
    @CsvSource({"realm, master, keycloak.administrative-realm", "realm, identivyr-admin, keycloak.administrative-realm", "realm, MASTER, keycloak.administrative-realm",
            "realm, a/b, setting.invalid-realm", "client-id, a b, setting.invalid-client-id", "read-clients, yes, setting.invalid-read-clients",
            "read-trusts, 1, setting.invalid-read-trusts", "read-accounts, on, setting.invalid-read-accounts",
            "read-trusts, false, setting.read-accounts-without-read-trusts",
            "realm-identity, x, setting.invalid-realm-identity", "page-size, 0, setting.invalid-page-size", "page-size, 1001, setting.invalid-page-size",
            "max-requests, 0, setting.invalid-max-requests", "max-observations, many, setting.invalid-max-observations"})
    void settings(String name, String value, String code) {
        assertThatThrownBy(() -> connector(Map.of(name, value))).isInstanceOfSatisfying(ConnectorException.class, e -> {
            assertThat(e.errorClass()).isEqualTo(ErrorClass.CONFIGURATION);
            assertThat(e.code()).isEqualTo(code);
        });
        assertThat(realm.requests).isEmpty();
    }

    @Test
    @DisplayName("A reader for which Keycloak would keep a session at every sign-in is refused before any question")
    void refreshToken() {
        realm.refreshToken = true;
        refusedFirst(ErrorClass.CONFIGURATION, "keycloak.reader-keeps-sessions");
        assertThat(realm.requests).containsExactly("POST token");
    }

    @Test
    void health() throws Exception {
        assertThat(connector(Map.of()).health().status()).isEqualTo(HealthStatus.UP);
        realm.tokenSeconds = -1;
        realm.issuer = null;
        assertThat(connector(Map.of()).health().status()).isEqualTo(HealthStatus.UP);
    }
}
