package io.identivyr.app.readplane.connector.keycloak;

import io.identivyr.app.readplane.connector.CoveragePlan;
import io.identivyr.app.readplane.connector.keycloak.RealmReader.End;
import io.identivyr.app.readplane.connector.keycloak.RealmReader.Findings;
import io.identivyr.app.readplane.connector.keycloak.RealmReader.Realm;
import io.identivyr.connector.spi.Capability;
import io.identivyr.connector.spi.CapabilityDeclaration;
import io.identivyr.connector.spi.Connector;
import io.identivyr.connector.spi.ConnectorConfiguration;
import io.identivyr.connector.spi.ConnectorDescriptor;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.connector.spi.DiscoveryRequest;
import io.identivyr.connector.spi.DiscoveryResult;
import io.identivyr.connector.spi.HealthReport;
import io.identivyr.connector.spi.HealthStatus;
import io.identivyr.connector.spi.ObservationSink;
import io.identivyr.connector.spi.Support;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageBoundary;
import io.identivyr.observation.ErrorClass;
import io.identivyr.observation.Facts;
import io.identivyr.observation.NativeId;
import io.identivyr.observation.ObjectType;
import io.identivyr.observation.ObservedType;
import io.identivyr.observation.Partition;
import io.identivyr.observation.Problem;
import io.identivyr.observation.RelationshipType;
import io.identivyr.observation.SourceLocator;
import io.identivyr.observation.SourceObjectRef;
import io.identivyr.observation.SourceSystemKey;
import io.identivyr.observation.Uncertainty;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Read-only connector for one realm of an enterprise Keycloak (ADR-061): its groups and roles; only if asked to, whom the
 * realm trusts to say who somebody is (external identity providers and directories), its accounts, and its clients.
 * Never the Keycloak that IDENTIVYR's own administrators sign in to.
 *
 * <ul>
 *   <li><b>Read only, checked.</b> It sends {@code GET} to a closed list of addresses ({@link Route}) and refuses to run
 *       with an account that has any role but the seven for looking, or in a realm where a permission could be given
 *       without a role ({@link RealmReader}).
 *   <li><b>No secrets.</b> No address whose purpose is a credential, a key or a session is in the list. Before any list of
 *       clients it asks for its own client: a Keycloak that shows the reader's own secret is refused. Of every answer only
 *       the named fields become values ({@link Shape}).
 *   <li><b>Consistency.</b> Keycloak offers neither a snapshot nor a marker of change. The realm is read twice, the second
 *       time from the start after the first has ended. A type that both readings describe alike is {@code BRACKETED}: it
 *       was so at the moment between them. One that differs is {@code FUZZY}. A change made and undone between the
 *       readings is not seen, nor is one that Keycloak's caches hide from both.
 *   <li><b>Source identity.</b> The realm's identifier with a digest of its issuer: a realm made again under the same name
 *       is another source.
 *   <li><b>Reading accounts can change them.</b> Keycloak checks the accounts it returns with their directory. They are read
 *       only if the instance is configured to, and only if Keycloak is told not to delete those that are gone. Two effects
 *       remain: it corrects the place it keeps of one that was moved, and deletes one whose directory is no longer in the
 *       realm. Of the other questions none is known to change anything; the sign-in leaves an event if the realm keeps them.
 * </ul>
 */
public final class KeycloakConnector implements Connector {

    public static final String TYPE = "keycloak";
    public static final String VERSION = "0.1.0";
    /** The file with the client secret, in the read plane's credential directory for this target. */
    public static final String SECRET_FILE = "keycloak_client_secret";

    public static final ObjectType REALM = new ObjectType("keycloak.realm");
    public static final ObjectType USER = new ObjectType("keycloak.user");
    public static final ObjectType GROUP = new ObjectType("keycloak.group");
    public static final ObjectType REALM_ROLE = new ObjectType("keycloak.realm-role");
    public static final ObjectType CLIENT = new ObjectType("keycloak.client");
    public static final ObjectType CLIENT_ROLE = new ObjectType("keycloak.client-role");
    public static final ObjectType IDENTITY_PROVIDER = new ObjectType("keycloak.identity-provider");
    public static final ObjectType USER_FEDERATION = new ObjectType("keycloak.user-federation");

    public static final RelationshipType MEMBER_OF = new RelationshipType("keycloak.member-of");
    public static final RelationshipType SUBGROUP_OF = new RelationshipType("keycloak.subgroup-of");
    public static final RelationshipType HAS_REALM_ROLE = new RelationshipType("keycloak.has-realm-role");
    public static final RelationshipType HAS_CLIENT_ROLE = new RelationshipType("keycloak.has-client-role");
    public static final RelationshipType INCLUDES_REALM_ROLE = new RelationshipType("keycloak.includes-realm-role");
    public static final RelationshipType INCLUDES_CLIENT_ROLE = new RelationshipType("keycloak.includes-client-role");
    public static final RelationshipType ROLE_OF_CLIENT = new RelationshipType("keycloak.role-of-client");
    public static final RelationshipType TRUSTS_PROVIDER = new RelationshipType("keycloak.trusts-identity-provider");
    public static final RelationshipType LINKED_TO_PROVIDER = new RelationshipType("keycloak.linked-to-identity-provider");
    public static final RelationshipType TRUSTS_DIRECTORY = new RelationshipType("keycloak.trusts-directory");
    public static final RelationshipType FROM_DIRECTORY = new RelationshipType("keycloak.from-directory");

    /** What is read of every realm. */
    public static final List<ObservedType> REALM_TYPES = List.of(REALM, GROUP, REALM_ROLE, SUBGROUP_OF, INCLUDES_REALM_ROLE);
    /** What is read only if the instance is configured to read whom the realm trusts. */
    public static final List<ObservedType> TRUST_TYPES = List.of(IDENTITY_PROVIDER, USER_FEDERATION, TRUSTS_PROVIDER, TRUSTS_DIRECTORY);
    /** What is read only if the instance is configured to read accounts, which can change them in Keycloak ({@link RealmReader}). */
    public static final List<ObservedType> ACCOUNT_TYPES = List.of(USER, LINKED_TO_PROVIDER, FROM_DIRECTORY, MEMBER_OF, HAS_REALM_ROLE);
    /** What is read only if the instance is configured to read clients. */
    public static final List<ObservedType> CLIENT_TYPES = List.of(CLIENT, CLIENT_ROLE, INCLUDES_CLIENT_ROLE, ROLE_OF_CLIENT);

    static final int DEFAULT_MAX_OBSERVATIONS = 500_000;
    static final int DEFAULT_MAX_REQUESTS = 20_000;
    static final int DEFAULT_PAGE_SIZE = 200;
    /** The realm of every Keycloak that administers the others, and the one IDENTIVYR's administrators sign in to. */
    private static final Set<String> REFUSED_REALMS = Set.of("master", "identivyr-admin");
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,99}");
    private static final Pattern REALM_IDENTITY = Pattern.compile("[0-9A-Za-z][0-9A-Za-z_-]{0,63}:[0-9a-f]{32}");

    private final SourceSystemKey source;
    private final String realm;
    private final String clientId;
    private final boolean clients;
    private final boolean trusts;
    private final boolean accounts;
    private final Optional<String> expectedIdentity;
    private final int pageSize;
    private final int maxObservations;
    private final int maxRequests;
    private final Duration backoff;
    private final Clock clock;
    private final KeycloakTransport transport;

    KeycloakConnector(ConnectorConfiguration configuration, Clock clock, KeycloakTransport transport, Duration backoff) throws ConnectorException {
        this.source = configuration.source();
        this.clock = clock;
        this.transport = transport;
        this.backoff = backoff;
        this.realm = realm(configuration);
        this.clientId = clientId(configuration);
        this.clients = onOff(configuration, "read-clients");
        this.trusts = onOff(configuration, "read-trusts");
        this.accounts = onOff(configuration, "read-accounts");
        if (accounts && !trusts) {
            // Without knowing the directories nothing says what reading an account would do.
            throw ConnectorException.configuration("setting.read-accounts-without-read-trusts");
        }
        this.expectedIdentity = configuration.setting("realm-identity").map(String::strip);
        if (expectedIdentity.isPresent() && !REALM_IDENTITY.matcher(expectedIdentity.get()).matches()) {
            throw ConnectorException.configuration("setting.invalid-realm-identity");
        }
        this.pageSize = intSetting(configuration, "page-size", DEFAULT_PAGE_SIZE, 1, 1000);
        this.maxObservations = intSetting(configuration, "max-observations", DEFAULT_MAX_OBSERVATIONS, 1, 5_000_000);
        this.maxRequests = intSetting(configuration, "max-requests", DEFAULT_MAX_REQUESTS, 1, 1_000_000);
    }

    /** The connector over HTTPS, with the client secret read from {@code secretFile}. */
    public static KeycloakConnector https(ConnectorConfiguration configuration, Clock clock, Path secretFile)
            throws ConnectorException, IOException, GeneralSecurityException {
        Duration timeout;
        try {
            timeout = Duration.parse(configuration.setting("request-timeout").orElse("PT30S").strip());
        } catch (DateTimeParseException e) {
            throw ConnectorException.configuration("setting.invalid-request-timeout");
        }
        if (timeout.compareTo(Duration.ofMillis(100)) < 0 || timeout.compareTo(Duration.ofMinutes(5)) > 0) {
            throw ConnectorException.configuration("setting.invalid-request-timeout");
        }
        Path ca;
        try {
            ca = Path.of(configuration.requiredSetting("ca-file").strip());
        } catch (InvalidPathException e) {
            throw ConnectorException.configuration("setting.invalid-ca-file");
        }
        if (!ca.isAbsolute() || !Files.isRegularFile(ca)) {
            throw ConnectorException.configuration("setting.invalid-ca-file");
        }
        KeycloakTransport transport;
        try {
            transport = KeycloakTransport.https(URI.create(configuration.requiredSetting("server").strip()), realm(configuration),
                    clientId(configuration), ca, secretFile, timeout);
        } catch (IllegalArgumentException e) {
            throw ConnectorException.configuration("setting.invalid-server-or-secret-file");
        }
        return new KeycloakConnector(configuration, clock, transport, Duration.ofSeconds(1));
    }

    private static String realm(ConnectorConfiguration c) throws ConnectorException {
        String realm = c.requiredSetting("realm").strip();
        if (!NAME.matcher(realm).matches()) {
            throw ConnectorException.configuration("setting.invalid-realm");
        }
        if (REFUSED_REALMS.contains(realm.toLowerCase(Locale.ROOT))) {
            throw ConnectorException.configuration("keycloak.administrative-realm");
        }
        return realm;
    }

    private static String clientId(ConnectorConfiguration c) throws ConnectorException {
        String id = c.requiredSetting("client-id").strip();
        if (!NAME.matcher(id).matches()) {
            throw ConnectorException.configuration("setting.invalid-client-id");
        }
        return id;
    }

    private static boolean onOff(ConnectorConfiguration c, String name) throws ConnectorException {
        return switch (c.setting(name).orElse("false").strip()) {
            case "true" -> true;
            case "false" -> false;
            default -> throw ConnectorException.configuration("setting.invalid-" + name);
        };
    }

    private static int intSetting(ConnectorConfiguration c, String name, int fallback, int min, int max) throws ConnectorException {
        try {
            int v = Integer.parseInt(c.setting(name).orElse(Integer.toString(fallback)).strip());
            if (v >= min && v <= max) {
                return v;
            }
        } catch (NumberFormatException e) {
            // Refused below.
        }
        throw ConnectorException.configuration("setting.invalid-" + name);
    }

    @Override
    public ConnectorDescriptor descriptor() {
        return new ConnectorDescriptor(TYPE, VERSION);
    }

    @Override
    public CapabilityDeclaration capabilities() {
        Map<Capability, Support> m = new EnumMap<>(Capability.class);
        m.put(Capability.FULL_DISCOVERY, Support.supported(
                "reads the groups and roles of one realm; its identity providers and directories, its accounts with their direct assignments, and its clients, each only if asked to"));
        m.put(Capability.PAGINATION, Support.supported("pages by position; the number of accounts is checked against Keycloak's own count"));
        m.put(Capability.INCREMENTAL_DISCOVERY, Support.unsupported(
                "Keycloak keeps administrative events only if told to, and they can hold whole records, secrets included"));
        m.put(Capability.DELETION_DETECTION, Support.unsupported("absence from a complete bracketed run is reported through coverage"));
        m.put(Capability.CHANGE_BRACKETING, Support.partial(
                "two whole readings compared type by type: a change made and undone between them is not seen"));
        m.put(Capability.POINT_IN_TIME_READ, Support.unsupported("Keycloak offers no snapshot of a realm"));
        m.put(Capability.TRANSITIVE_MEMBERSHIP, Support.unsupported("direct assignments and memberships only, never expanded"));
        return new CapabilityDeclaration(m);
    }

    private List<ObservedType> types() {
        List<ObservedType> types = new ArrayList<>(REALM_TYPES);
        if (trusts) {
            types.addAll(TRUST_TYPES);
        }
        if (clients) {
            types.addAll(CLIENT_TYPES);
        }
        if (accounts) {
            types.addAll(ACCOUNT_TYPES);
        }
        if (accounts && clients) {
            types.add(HAS_CLIENT_ROLE);
        }
        return types;
    }

    @Override
    public CoverageBoundary boundary() {
        return CoverageBoundary.wholeSource(source, types());
    }

    @Override
    public Map<ObjectType, Set<String>> attributes() {
        Map<ObjectType, Set<String>> m = new LinkedHashMap<>();
        m.put(REALM, Set.of("name", "issuer"));
        m.put(GROUP, Set.of("name", "path"));
        m.put(REALM_ROLE, Set.of("name", "composite"));
        if (accounts) {
            m.put(USER, Set.of("username", "username_withheld", "enabled", "created_at", "service_account", "directory_object_guid"));
        }
        if (trusts) {
            m.put(IDENTITY_PROVIDER, Set.of("alias", "protocol", "enabled", "configuration_read", "trust_email", "link_only", "issuer",
                    "validate_signature", "sign_in_server"));
            m.put(USER_FEDERATION, Set.of("name", "provider", "enabled", "vendor", "edit_mode", "import_enabled", "deletes_missing_accounts",
                    "servers", "users_dn", "account_identifier", "trust_email"));
        }
        if (clients) {
            m.put(CLIENT, Set.of("client_id", "enabled", "public_client", "bearer_only", "protocol", "authentication", "service_account",
                    "standard_flow", "implicit_flow", "direct_grant", "full_scope"));
            m.put(CLIENT_ROLE, Set.of("name", "composite"));
        }
        return m;
    }

    @Override
    public HealthReport health() {
        try {
            api(clock.instant().plusSeconds(60)).claims();
            return HealthReport.up(clock.instant());
        } catch (ConnectorException e) {
            return HealthReport.of(HealthStatus.DOWN, e.errorClass(), clock.instant());
        }
    }

    private KeycloakApi api(Instant deadline) {
        return new KeycloakApi(transport, clock, deadline, pageSize, maxRequests, backoff);
    }

    @Override
    public DiscoveryResult discoverFull(DiscoveryRequest request, ObservationSink sink) throws ConnectorException {
        KeycloakApi api = api(request.deadline());
        First first = new First();
        read(api, first);
        Second second = new Second(first);
        read(api, second);

        CoveragePlan plan = new CoveragePlan(clock, ConsistencyClass.BRACKETED);
        plan.touch(Partition.SOURCE, types());
        SourceLocator at = new SourceLocator("keycloak:" + realm);
        for (Record r : first.records.keySet()) {
            if (r instanceof Found f) {
                plan.object(Partition.SOURCE, ref(f.end()), f.facts(), at, Set.of());
            } else if (r instanceof Edge e) {
                plan.relationship(Partition.SOURCE, e.type(), ref(e.from()), ref(e.to()), at,
                        first.objects.contains(e.from()) && first.objects.contains(e.to()) ? Set.of() : Set.of(Uncertainty.UNRESOLVED_REFERENCE));
            }
        }
        first.rejected.forEach((what, times) -> {
            plan.partial(Partition.SOURCE, what.type());
            plan.problem(new Problem(what.errorClass(), what.code(), Optional.of(new SourceLocator("keycloak:" + what.type().value())), times));
        });
        for (ObservedType type : types()) {
            if (second.differs(type)) {
                plan.weaken(Partition.SOURCE, type, ConsistencyClass.FUZZY);
            }
        }
        plan.emit(request.deadline(), sink);
        return new DiscoveryResult(plan.coverage(boundary()), plan.problems("keycloak.more-problems"), Optional.empty(), Optional.empty(),
                Optional.of(first.identity));
    }

    private void read(KeycloakApi api, Findings findings) throws ConnectorException {
        new RealmReader(api, transport, realm, clientId, Set.copyOf(types()), findings).read();
    }

    private SourceObjectRef ref(End end) {
        return new SourceObjectRef(source, end.type(), new NativeId(end.id()));
    }

    /** The identity of a realm: its identifier and where it is, since a copy of a realm keeps the identifier. */
    static String identity(Realm realm) throws ConnectorException {
        String identity;
        try {
            identity = realm.id() + ":" + HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(realm.issuer().getBytes(StandardCharsets.UTF_8)), 0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        if (!REALM_IDENTITY.matcher(identity).matches()) {
            throw KeycloakApi.invalid();
        }
        return identity;
    }

    // --- The two readings -----------------------------------------------------------------------

    private sealed interface Record permits Found, Edge {
        ObservedType observed();
    }

    private record Found(End end, Facts facts) implements Record {
        @Override
        public ObservedType observed() {
            return end.type();
        }
    }

    private record Edge(RelationshipType type, End from, End to) implements Record {
        @Override
        public ObservedType observed() {
            return type;
        }
    }

    private record Rejected(ObservedType type, ErrorClass errorClass, String code) {
    }

    /** The first reading: what will be reported. */
    private final class First implements Findings {
        /** Each record, and whether the second reading had it too. */
        final Map<Record, Boolean> records = new LinkedHashMap<>();
        final Set<End> objects = new HashSet<>();
        final Map<ObservedType, Long> counts = new HashMap<>();
        final Map<Rejected, Long> rejected = new LinkedHashMap<>();
        /** Types where a record came twice: a list moved while its pages were read. */
        final Set<ObservedType> moved = new HashSet<>();
        String identity;

        @Override
        public void realm(Realm realm) throws ConnectorException {
            identity = identity(realm);
            if (expectedIdentity.isPresent() && !expectedIdentity.get().equals(identity)) {
                throw new ConnectorException(ErrorClass.CONFIGURATION, "keycloak.realm-mismatch");
            }
        }

        @Override
        public void object(ObjectType type, String id, Facts facts) throws ConnectorException {
            End end = new End(type, id);
            if (objects.add(end)) {
                add(new Found(end, facts));
            } else {
                moved.add(type);
            }
        }

        @Override
        public void relationship(RelationshipType type, End from, End to) throws ConnectorException {
            add(new Edge(type, from, to));
        }

        private void add(Record r) throws ConnectorException {
            if (records.putIfAbsent(r, false) != null) {
                moved.add(r.observed());
                return;
            }
            if (records.size() > maxObservations) {
                throw new ConnectorException(ErrorClass.LIMIT_EXCEEDED, "keycloak.too-many-observations");
            }
            counts.merge(r.observed(), 1L, Long::sum);
        }

        @Override
        public void rejected(ObservedType type, ErrorClass errorClass, String code) {
            rejected.merge(new Rejected(type, errorClass, code), 1L, Long::sum);
        }
    }

    /** The second reading: compared with the first as it comes, not kept. */
    private static final class Second implements Findings {
        private final First first;
        private final Map<ObservedType, Long> counts = new HashMap<>();
        private final Map<Rejected, Long> rejected = new HashMap<>();
        private final Set<ObservedType> different = new HashSet<>();

        Second(First first) {
            this.first = first;
        }

        @Override
        public void realm(Realm realm) throws ConnectorException {
            if (!first.identity.equals(identity(realm))) {
                throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "keycloak.realm-changed");
            }
        }

        @Override
        public void object(ObjectType type, String id, Facts facts) {
            compare(new Found(new End(type, id), facts));
        }

        @Override
        public void relationship(RelationshipType type, End from, End to) {
            compare(new Edge(type, from, to));
        }

        private void compare(Record r) {
            counts.merge(r.observed(), 1L, Long::sum);
            // Not in the first reading, or here for the second time: a record that comes twice can hide one that is missing.
            if (!Boolean.FALSE.equals(first.records.replace(r, true))) {
                different.add(r.observed());
            }
        }

        @Override
        public void rejected(ObservedType type, ErrorClass errorClass, String code) {
            rejected.merge(new Rejected(type, errorClass, code), 1L, Long::sum);
        }

        /** Whether the readings disagree on a type. */
        boolean differs(ObservedType type) {
            return different.contains(type) || first.moved.contains(type)
                    || !first.counts.getOrDefault(type, 0L).equals(counts.getOrDefault(type, 0L))
                    || !of(type, first.rejected).equals(of(type, rejected));
        }

        private static Map<Rejected, Long> of(ObservedType type, Map<Rejected, Long> all) {
            Map<Rejected, Long> out = new HashMap<>();
            all.forEach((r, times) -> {
                if (r.type().equals(type)) {
                    out.put(r, times);
                }
            });
            return out;
        }
    }
}
