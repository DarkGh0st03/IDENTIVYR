package io.identivyr.app.core.access;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.app.core.access.SourceLoader.Bounds;
import io.identivyr.app.core.access.TrustReport.Options;
import io.identivyr.observation.projection.CurrentStateProjection;
import io.identivyr.observation.projection.CurrentStateProjection.ObjectKey;
import io.identivyr.observation.projection.CurrentStateProjection.ProjectionSession;
import io.identivyr.observation.projection.CurrentStateProjection.RelationshipKey;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.EndpointState;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.EvidenceScope;
import io.identivyr.observation.projection.Projection.FactVersion;
import io.identivyr.observation.projection.Projection.Freshness;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.OpenRun;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.RunRef;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Whom a realm trusts: what the report says, what it says it doesn't know, and when it says which directory it is. */
class TrustReportTest {

    private static final UUID RUN = new UUID(1, 1);
    private static final String P = "--identivyr.trust-report.";
    private static final String DOMAIN = "S-1-5-21-1-2-3";
    private static final String OTHER_DOMAIN = "S-1-5-21-7-8-9";
    private static final List<String> REALM = List.of("realm", "user", "identity-provider", "user-federation");
    private static final List<String> REALM_LINKS = List.of("trusts-identity-provider", "trusts-directory", "linked-to-identity-provider", "from-directory");

    private final Map<String, SourceState> sources = new TreeMap<>();
    private final Map<String, List<ObjectState>> objects = new LinkedHashMap<>();
    private final Map<String, List<RelationshipState>> links = new LinkedHashMap<>();
    private final Map<String, List<CoverageEntryState>> coverage = new LinkedHashMap<>();
    private int pages;

    // --- A state of the platform ----------------------------------------------------------------

    private static RunRef run() {
        return new RunRef(RUN, "PUBLISHED", "COMPLETE", "BRACKETED", "i", "t", Instant.EPOCH, Instant.EPOCH, Instant.EPOCH, null, null, null, null,
                "identity", Instant.EPOCH, Instant.EPOCH, "0.1.0");
    }

    private void source(String key, String type, boolean read, OpenRun open) {
        sources.put(key, new SourceState(key, true, "i", type, List.of(), "identity", "identity", null, null, read ? run() : null, null, open, List.of(), 0,
                false, null, List.of(), IdentityConfidence.CONFIRMED, List.of(), null, null, List.of(), "e1"));
        objects.put(key, new ArrayList<>());
        links.put(key, new ArrayList<>());
        coverage.put(key, new ArrayList<>());
    }

    private void entry(String source, Kind kind, String type, EntryResult result, FreshnessState freshness) {
        coverage.get(source).removeIf(c -> c.entry().type().equals(type));
        coverage.get(source).add(new CoverageEntryState(new EntryKey("source", kind, type), true, true, result, null, null, null, null, null,
                new Freshness(freshness, null, null, null, Duration.ofHours(6)), List.of(), new EvidenceScope(RUN, "run")));
    }

    private void realm(boolean clients) {
        source("kc", "keycloak", true, null);
        REALM.forEach(t -> entry("kc", Kind.OBJECT, "keycloak." + t, EntryResult.COMPLETE_ELIGIBLE, FreshnessState.FRESH));
        REALM_LINKS.forEach(t -> entry("kc", Kind.RELATIONSHIP, "keycloak." + t, EntryResult.COMPLETE_ELIGIBLE, FreshnessState.FRESH));
        if (clients) {
            entry("kc", Kind.OBJECT, "keycloak.client", EntryResult.COMPLETE_ELIGIBLE, FreshnessState.FRESH);
        }
        object("kc", "keycloak.realm", "realm-1", "name", "corp", "issuer", "https://kc.test/realms/corp");
    }

    private void object(String source, String type, String id, String... facts) {
        object(source, type, id, "OBSERVED", facts);
    }

    private void object(String source, String type, String id, Presence presence, String... facts) {
        object(source, type, id, presence.name(), facts);
    }

    private enum Presence { NOT_OBSERVED_IN_COMPLETE_RUN }

    private void object(String source, String type, String id, String presence, String[] facts) {
        Map<String, String> f = new TreeMap<>();
        for (int i = 0; i < facts.length; i += 2) {
            f.put(facts[i], facts[i + 1]);
        }
        objects.get(source).add(new ObjectState(source, type, id, "source", Applicability.CONTEMPORARY, List.of(), presence,
                new FactVersion(1, RUN, RUN, Instant.EPOCH, f), new LatestObservation(RUN, RUN, Instant.EPOCH, Instant.EPOCH, List.of()), RUN, Instant.EPOCH,
                null, null, IdentityConfidence.CONFIRMED));
        objects.get(source).sort(Comparator.comparing(ObjectState::type).thenComparing(ObjectState::nativeId));
    }

    private void link(String type, String from, String to, String presence, Applicability applicability) {
        links.get("kc").add(new RelationshipState("kc", "keycloak." + type, new EndpointState("a", from, true, null, null, RUN),
                new EndpointState("b", to, true, null, null, RUN), "source", applicability, List.of(), presence,
                new LatestObservation(RUN, RUN, Instant.EPOCH, Instant.EPOCH, List.of()), RUN, Instant.EPOCH, null, null, null, IdentityConfidence.CONFIRMED));
        links.get("kc").sort(Comparator.comparing(RelationshipState::type).thenComparing(r -> r.from().nativeId()).thenComparing(r -> r.to().nativeId()));
    }

    private void link(String type, String from, String to) {
        link(type, from, to, "OBSERVED", Applicability.CONTEMPORARY);
    }

    private void federation(String id) {
        object("kc", "keycloak.user-federation", id, "name", id, "provider", "ldap", "servers", "ldaps://dc1.corp.example");
        link("trusts-directory", "realm-1", id);
    }

    private void imported(String user, String federation, String guid) {
        object("kc", "keycloak.user", user, "username", user, "directory_object_guid", guid);
        link("from-directory", user, federation);
    }

    private void directory(String key) {
        source(key, "active-directory", true, null);
    }

    /** Reads as the projection does: ordered, after a position, never more than asked. */
    private CurrentStateProjection projection() {
        return new CurrentStateProjection() {
            @Override
            public <T> T read(Reader<T> reader) {
                return reader.read(new ProjectionSession() {
                    @Override
                    public EvaluationContext context() {
                        return new EvaluationContext(Instant.EPOCH, "cfg", Map.of());
                    }

                    @Override
                    public List<SourceState> sources() {
                        return List.copyOf(sources.values());
                    }

                    @Override
                    public Optional<SourceState> source(String source) {
                        return Optional.ofNullable(sources.get(source));
                    }

                    @Override
                    public List<CoverageEntryState> coverage(String source) {
                        return coverage.get(source);
                    }

                    @Override
                    public List<ObjectState> objects(String source, Optional<ObjectKey> after, int limit) {
                        pages++;
                        return objects.get(source).stream().filter(o -> after.isEmpty() || o.type().compareTo(after.get().type()) > 0
                                || o.type().equals(after.get().type()) && o.nativeId().compareTo(after.get().nativeId()) > 0).limit(limit).toList();
                    }

                    @Override
                    public List<RelationshipState> relationships(String source, Optional<RelationshipKey> after, int limit) {
                        pages++;
                        return links.get(source).stream().filter(r -> after.isEmpty() || key(r).compareTo(key(after.get())) > 0).limit(limit).toList();
                    }
                });
            }
        };
    }

    private static String key(RelationshipState r) {
        return key(new RelationshipKey(r.type(), r.from().type(), r.from().nativeId(), r.to().type(), r.to().nativeId()));
    }

    private static String key(RelationshipKey k) {
        return String.join("\u0001", k.type(), k.fromType(), k.fromNativeId(), k.toType(), k.toNativeId());
    }

    private Map<String, Object> report(String... args) {
        return report(100_000, args);
    }

    private Map<String, Object> report(int maxItems, String... args) {
        return TrustReport.report(projection(), new Bounds(10, maxItems, 1000, 2, Duration.ofMinutes(1)), System::nanoTime, Options.of(args));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> report, String name) {
        return (List<Map<String, Object>>) report.get(name);
    }

    private static List<Object> reasons(Map<String, Object> report) {
        return list(report, "missing").stream().map(m -> m.get("reason")).toList();
    }

    private static List<Map<String, Object>> trusts(Map<String, Object> report, String kind) {
        return list(report, "trusts").stream().filter(t -> t.get("trusts").equals(kind)).toList();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> observedDirectory(Map<String, Object> report) {
        assertThat(trusts(report, "directory")).hasSize(1);
        return (Map<String, Object>) trusts(report, "directory").getFirst().get("observed_directory");
    }

    // --- What a realm trusts --------------------------------------------------------------------

    @Test
    @DisplayName("Providers with how many accounts are linked, directories with how many are imported, clients with an account of their own")
    void trusts() {
        realm(true);
        object("kc", "keycloak.identity-provider", "idp-1", "alias", "partner", "configuration_read", "true", "issuer", "https://login.partner.example");
        object("kc", "keycloak.identity-provider", "idp-2", "alias", "other", "configuration_read", "true");
        link("trusts-identity-provider", "realm-1", "idp-1");
        link("trusts-identity-provider", "realm-1", "idp-2");
        for (String u : List.of("u1", "u2", "u3")) {
            object("kc", "keycloak.user", u, "username", "name-of-" + u);
            link("linked-to-identity-provider", u, "idp-1");
        }
        federation("fed-1");
        imported("u4", "fed-1", "g4");
        object("kc", "keycloak.client", "client-1", "client_id", "payroll", "service_account", "true");
        object("kc", "keycloak.client", "client-2", "client_id", "without", "service_account", "false");
        Map<String, Object> r = report();
        assertThat(list(r, "missing")).isEmpty();
        assertThat(list(r, "sources")).singleElement().satisfies(s -> assertThat(s).containsEntry("realm", "corp").containsEntry("realm_id", "realm-1")
                .containsEntry("issuer", "https://kc.test/realms/corp").containsEntry("identity", "identity").containsEntry("clients_read", true)
                .containsEntry("accounts_read", true).containsEntry("trusts_read", true));
        assertThat(trusts(r, "identity-provider")).extracting(t -> t.get("id") + " " + t.get("linked_accounts")).containsExactly("idp-1 3", "idp-2 0");
        assertThat(trusts(r, "identity-provider").getFirst()).containsEntry("certainty", "observed").containsEntry("run", RUN.toString())
                .containsEntry("proof", "keycloak.trusts-identity-provider").containsEntry("coverage", "COMPLETE_ELIGIBLE")
                .containsEntry("facts", Map.of("alias", "partner", "configuration_read", "true", "issuer", "https://login.partner.example"));
        assertThat(trusts(r, "directory")).extracting(t -> t.get("imported_accounts")).containsExactly(1L);
        assertThat(trusts(r, "client-with-service-account")).singleElement().satisfies(t -> assertThat(t).containsEntry("id", "client-1")
                .containsEntry("certainty", "observed").containsEntry("proof", "keycloak.client").containsEntry("coverage", "COMPLETE_ELIGIBLE"));
        assertThat(list(r, "sources").getFirst().get("effects").toString()).as("what reading accounts can do").contains("moved", "deletes");
        assertThat(r.toString()).as("accounts are counted, not named").doesNotContain("name-of-");
    }

    @Test
    @DisplayName("What a complete run no longer saw is not trusted any more; what is not certain is said to be uncertain")
    void goneAndUncertain() {
        realm(false);
        object("kc", "keycloak.identity-provider", "idp-1", "alias", "gone");
        object("kc", "keycloak.identity-provider", "idp-2", "alias", "doubt");
        link("trusts-identity-provider", "realm-1", "idp-1", "NOT_OBSERVED_IN_COMPLETE_RUN", Applicability.NOT_OBSERVED_IN_COMPLETE_RUN);
        link("trusts-identity-provider", "realm-1", "idp-2", "OBSERVED", Applicability.UNCERTAIN);
        link("trusts-identity-provider", "realm-1", "idp-3");
        assertThat(trusts(report(), "identity-provider")).extracting(t -> t.get("id") + " " + t.get("certainty") + " " + t.containsKey("facts"))
                .containsExactly("idp-2 uncertain true", "idp-3 uncertain false");
    }

    @Test
    @DisplayName("Nothing asked for: trusts, accounts and clients are said to be not read, and nothing is shown as none")
    void nothingAskedFor() {
        realm(false);
        coverage.get("kc").removeIf(c -> !c.entry().type().equals("keycloak.realm"));
        Map<String, Object> r = report();
        assertThat(reasons(r)).containsExactly("trusts-not-read", "accounts-not-read", "clients-not-read");
        assertThat(list(r, "sources").getFirst()).containsEntry("trusts_read", false).containsEntry("accounts_read", false).containsEntry("clients_read", false)
                .doesNotContainKey("effects");
        assertThat(TrustReport.text(r)).contains("trusts NOT READ, accounts NOT READ, clients NOT READ").doesNotContain("EFFECTS");
    }

    @Test
    @DisplayName("Allowed by the core and never asked for by the connector: not read, and no effect on accounts is said")
    void allowedAndNeverAskedFor() {
        realm(true);
        List<String> types = coverage.get("kc").stream().map(c -> c.entry().type()).filter(t -> !t.equals("keycloak.realm")).toList();
        coverage.get("kc").removeIf(c -> !c.entry().type().equals("keycloak.realm"));
        types.forEach(t -> entry("kc", Kind.OBJECT, t, EntryResult.NEVER_ATTEMPTED, FreshnessState.FRESH));
        Map<String, Object> r = report();
        assertThat(reasons(r)).containsExactly("trusts-not-read", "accounts-not-read", "clients-not-read");
        assertThat(list(r, "sources").getFirst()).containsEntry("accounts_read", false).doesNotContainKey("effects");
    }

    @ParameterizedTest
    @CsvSource({", accounts-not-read", "PARTIAL, accounts-not-read-completely", "COMPLETE_NOT_ELIGIBLE, accounts-not-read-completely"})
    @DisplayName("Accounts never asked for, or read and perhaps not all: no count in either case, and the reason tells the two apart")
    void accountsNotCounted(EntryResult result, String reason) {
        realm(false);
        for (String t : List.of("linked-to-identity-provider", "from-directory")) {
            coverage.get("kc").removeIf(c -> c.entry().type().equals("keycloak." + t));
            if (result != null) {
                entry("kc", Kind.RELATIONSHIP, "keycloak." + t, result, FreshnessState.FRESH);
            }
        }
        if (result == null) {
            coverage.get("kc").removeIf(c -> c.entry().type().equals("keycloak.user"));
        }
        object("kc", "keycloak.identity-provider", "idp-1", "alias", "partner");
        link("trusts-identity-provider", "realm-1", "idp-1");
        federation("fed-1");
        Map<String, Object> r = report();
        String entry = result == null ? "" : "entry-" + result.name().toLowerCase(Locale.ROOT).replace('_', '-');
        assertThat(reasons(r)).containsExactlyElementsOf(result == null ? List.of("accounts-not-read", "clients-not-read") : List.of("clients-not-read", entry, entry));
        assertThat(trusts(r, "identity-provider").getFirst()).doesNotContainKey("linked_accounts").containsEntry("not_counted", reason);
        assertThat(trusts(r, "directory").getFirst()).doesNotContainKey("imported_accounts").containsEntry("not_counted", reason);
        assertThat(observedDirectory(r)).containsEntry("state", "not-proven").containsEntry("reason", reason);
        assertThat(TrustReport.text(r)).contains("; accounts not counted (" + reason + ")").doesNotContain("0 linked", "0 imported");
    }

    // --- Which directory it is ------------------------------------------------------------------

    @Test
    @DisplayName("The identifiers of imported accounts, found in one observed domain, prove it; how many of them is said")
    void proven() {
        realm(false);
        federation("fed-1");
        imported("u1", "fed-1", "g1");
        imported("u2", "fed-1", "g2");
        imported("u3", "fed-1", "g3");
        directory("ad");
        object("ad", "ad.user", "g1", "object_sid", DOMAIN + "-1101");
        object("ad", "ad.computer", "g2", "object_sid", DOMAIN + "-1102");
        object("ad", "ad.group", "g3", "object_sid", OTHER_DOMAIN + "-1103");
        object("ad", "ad.user", "g9", "object_sid", OTHER_DOMAIN + "-1104");
        assertThat(observedDirectory(report())).isEqualTo(Map.of("state", "proven", "domains", List.of(DOMAIN), "sources", List.of("ad"),
                "identifiers_found", 2L, "identifiers", 3L, "computers", 1L));
    }

    @Test
    @DisplayName("Not proven: no observed directory, one never read, no account with an identifier, none found, one gone; the server's name never counts")
    void notProven() {
        realm(false);
        federation("fed-1");
        assertThat(observedDirectory(report())).containsEntry("state", "not-proven").containsEntry("reason", "no-account-with-an-identifier");
        imported("u1", "fed-1", "g1");
        assertThat(observedDirectory(report())).containsEntry("state", "not-proven").containsEntry("reason", "no-directory-observed");
        source("ad", "active-directory", false, null);
        assertThat(observedDirectory(report())).containsEntry("reason", "no-directory-observed");
        directory("ad");
        object("ad", "ad.user", "g2", "object_sid", DOMAIN + "-1101", "dns", "dc1.corp.example");
        assertThat(observedDirectory(report())).containsEntry("state", "not-proven").containsEntry("reason", "no-identifier-found");
        object("ad", "ad.user", "g1", Presence.NOT_OBSERVED_IN_COMPLETE_RUN, "object_sid", DOMAIN + "-1100");
        assertThat(observedDirectory(report())).containsEntry("reason", "no-identifier-found").containsEntry("identifiers_found", 0L);
    }

    @Test
    @DisplayName("Identifiers in two domains contradict each other: no domain is chosen")
    void contradictory() {
        realm(false);
        federation("fed-1");
        imported("u1", "fed-1", "g1");
        imported("u2", "fed-1", "g2");
        directory("ad1");
        directory("ad2");
        object("ad1", "ad.user", "g1", "object_sid", DOMAIN + "-1101");
        object("ad2", "ad.user", "g2", "object_sid", OTHER_DOMAIN + "-1101");
        assertThat(observedDirectory(report())).containsEntry("state", "contradictory").containsEntry("domains", List.of(DOMAIN, OTHER_DOMAIN))
                .containsEntry("sources", List.of("ad1", "ad2"));
    }

    @Test
    @DisplayName("One domain read by two sources is one domain; two directories of a realm are told apart")
    void sameDomainTwice() {
        realm(false);
        federation("fed-1");
        federation("fed-2");
        imported("u1", "fed-1", "g1");
        imported("u2", "fed-2", "g2");
        directory("ad1");
        directory("ad2");
        object("ad1", "ad.user", "g1", "object_sid", DOMAIN + "-1101");
        object("ad2", "ad.user", "g1", "object_sid", DOMAIN + "-1101");
        assertThat(trusts(report(), "directory")).extracting(t -> String.valueOf(((Map<?, ?>) t.get("observed_directory")).get("state"))).containsExactly("proven", "not-proven");
    }

    // --- What was not read ----------------------------------------------------------------------

    @Test
    @DisplayName("No realm, a realm never read, clients not read, an entry nobody allowed, a run in progress")
    void missing() {
        assertThat(reasons(report())).containsExactly("no-realm-read");
        source("kc", "keycloak", false, null);
        assertThat(reasons(report())).containsExactly("source-never-read");
        realm(false);
        object("kc", "keycloak.user", "u1", "username", "service-account-x", "service_account", "undetermined");
        object("kc", "keycloak.user", "u2", "username", "x", "service_account", "false");
        Map<String, Object> r = report();
        assertThat(reasons(r)).containsExactly("clients-not-read", "service-accounts-undetermined");
        assertThat(list(r, "missing").getLast().get("detail").toString()).startsWith("1 accounts");
        assertThat(list(r, "sources").getFirst()).containsEntry("clients_read", false);
        coverage.get("kc").removeIf(c -> c.entry().type().equals("keycloak.trusts-directory"));
        assertThat(reasons(report())).contains("entry-not-covered");
        source("kc", "keycloak", true, new OpenRun(run(), null, null, null));
        entry("kc", Kind.OBJECT, "keycloak.realm", EntryResult.COMPLETE_ELIGIBLE, FreshnessState.FRESH);
        assertThat(reasons(report())).contains("run-in-progress");
    }

    @ParameterizedTest
    @EnumSource(EntryResult.class)
    @DisplayName("An entry that was not read well enough to conclude an absence is named; only one that was is not")
    void entries(EntryResult result) {
        realm(false);
        entry("kc", Kind.RELATIONSHIP, "keycloak.trusts-identity-provider", result, FreshnessState.FRESH);
        List<Object> reasons = reasons(report());
        if (result == EntryResult.COMPLETE_ELIGIBLE) {
            assertThat(reasons).containsExactly("clients-not-read");
        } else {
            assertThat(reasons).containsExactly("clients-not-read", "entry-" + result.name().toLowerCase().replace('_', '-'));
        }
    }

    @ParameterizedTest
    @EnumSource(value = FreshnessState.class, names = "FRESH", mode = EnumSource.Mode.EXCLUDE)
    void old(FreshnessState state) {
        realm(false);
        entry("kc", Kind.OBJECT, "keycloak.user-federation", EntryResult.COMPLETE_ELIGIBLE, state);
        assertThat(reasons(report())).contains("entry-" + state.name().toLowerCase().replace('_', '-'));
    }

    @Test
    @DisplayName("A provider whose configuration was not read is named")
    void unknownProvider() {
        realm(false);
        object("kc", "keycloak.identity-provider", "idp-1", "alias", "github", "configuration_read", "false");
        link("trusts-identity-provider", "realm-1", "idp-1");
        assertThat(list(report(), "missing")).anySatisfy(m -> assertThat(m).containsEntry("reason", "provider-configuration-not-read")
                .containsEntry("about", "kc/idp-1"));
    }

    // --- Options, limits, text ------------------------------------------------------------------

    @Test
    void theSourceOption() {
        realm(false);
        source("kc2", "keycloak", false, null);
        directory("ad");
        assertThat(list(report(P + "source=kc"), "sources")).hasSize(1);
        assertThat(list(report(), "sources")).hasSize(2);
        for (String s : List.of("ad", "none")) {
            assertThatThrownBy(() -> report(P + "source=" + s)).isInstanceOf(EvaluationRefusedException.class)
                    .extracting(e -> ((EvaluationRefusedException) e).bound()).isEqualTo("unknown-or-not-a-keycloak-source");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {P + "format=xml", P + "format", P + "source=", P + "limit=1", "--identivyr.trustReport.format=json", "format=json", "--format"})
    void optionsRefused(String option) {
        assertThatThrownBy(() -> Options.of(new String[] {option})).isInstanceOf(EvaluationRefusedException.class);
        assertThat(TrustReport.run(new String[] {option}, Map.of())).isEqualTo(3);
    }

    @Test
    void optionsRead() {
        assertThatThrownBy(() -> Options.of(new String[] {P + "format=json", P + "format=text"})).isInstanceOf(EvaluationRefusedException.class);
        Options o = Options.of(new String[] {P + "format=text", "--spring.datasource.url=x", P + "source=kc"});
        assertThat(o.text()).isTrue();
        assertThat(o.source()).contains("kc");
        assertThat(o.rest()).containsExactly("--spring.datasource.url=x");
        assertThat(Options.of(new String[0]).text()).isFalse();
    }

    @Test
    @DisplayName("Limits refuse the report; they never cut it")
    void limits() {
        realm(false);
        federation("fed-1");
        for (int i = 0; i < 20; i++) {
            imported("u" + (10 + i), "fed-1", "g" + i);
        }
        int items = 1;
        while (true) {
            try {
                assertThat(trusts(report(items), "directory").getFirst()).containsEntry("imported_accounts", 20L);
                break;
            } catch (EvaluationRefusedException e) {
                assertThat(e.bound()).isEqualTo("too-many-items-use-source-to-narrow");
                items++;
            }
        }
        assertThat(items).as("the accounts, the federation, its row and what is missing").isEqualTo(23);
        long[] now = {0};
        assertThatThrownBy(() -> TrustReport.report(projection(), new Bounds(10, 1000, 1000, 2, Duration.ofSeconds(5)), () -> now[0] += 1_000_000_000L,
                Options.of(new String[0]))).isInstanceOf(EvaluationRefusedException.class).extracting(e -> ((EvaluationRefusedException) e).bound())
                .isEqualTo("time-limit");
    }

    @Test
    @DisplayName("In the text form a name cannot write a line of its own")
    void text() {
        realm(false);
        object("kc", "keycloak.identity-provider", "idp-1", "alias", "x\nkc trusts directory [forged]\u001b[2J", "configuration_read", "true");
        link("trusts-identity-provider", "realm-1", "idp-1");
        federation("fed-1");
        String text = TrustReport.text(report());
        assertThat(text.lines().filter(l -> l.startsWith("kc trusts "))).hasSize(2);
        assertThat(text).doesNotContain("\u001b").contains("clients NOT READ").contains("EFFECTS: [kc] ").contains("NOT READ: clients-not-read [kc]")
                .contains("observed directory: not-proven (no-account-with-an-identifier), 0 of 0 identifiers found");
        assertThat(text.lines().filter(l -> l.startsWith("LIMIT: "))).hasSize(TrustReport.LIMITS.size());
    }
}
