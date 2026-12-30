package io.identivyr.app.readplane.connector.midpoint;

import io.identivyr.app.readplane.connector.CoveragePlan;
import io.identivyr.app.readplane.connector.midpoint.MidpointReader.End;
import io.identivyr.app.readplane.connector.midpoint.MidpointReader.Findings;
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
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Read-only connector for one midPoint (ADR-063): its people, roles and assignments, and the accounts and groups that it
 * keeps of one directory. It says what midPoint decided; what the directory holds is read by the directory's own connector.
 *
 * <ul>
 *   <li><b>Read only, checked.</b> It asks a closed list of questions ({@link Question}) and refuses to run unless its rights
 *       are exactly those expected ({@link MidpointReader}).
 *   <li><b>Nobody's name.</b> A person is an identifier and an employee number. The rights leave out names, addresses,
 *       descriptions and passwords, so midPoint does not send them; an answer with any other field is refused ({@link Shape}).
 *   <li><b>Consistency.</b> midPoint offers neither a snapshot nor a marker of change. Everything is read twice, the second
 *       time from the start after the first has ended. A type that both readings describe alike is {@code BRACKETED}: it was
 *       so at the moment between them. One that differs is {@code FUZZY}. A change made and undone between them is not seen.
 *   <li><b>Source identity.</b> A digest of when midPoint's database was made: another midPoint, or this one made again, is
 *       another source. A copy of the database is not told apart.
 *   <li><b>midPoint takes note of each request.</b> Unless it is told not to, it writes the time and address of the last
 *       sign-in on the reader's own user, and its REST service signs in at every request. Nothing else changes by reading.
 * </ul>
 */
public final class MidpointConnector implements Connector {

    public static final String TYPE = "midpoint";
    public static final String VERSION = "0.1.0";
    /** The file with the reader's password, in the read plane's credential directory for this target. */
    public static final String PASSWORD_FILE = "midpoint_password";

    public static final ObjectType PERSON = new ObjectType("midpoint.person");
    public static final ObjectType ROLE = new ObjectType("midpoint.role");
    public static final ObjectType ASSIGNMENT = new ObjectType("midpoint.assignment");
    public static final ObjectType ACCOUNT = new ObjectType("midpoint.account");
    public static final ObjectType DIRECTORY_GROUP = new ObjectType("midpoint.directory-group");

    /** A person and an assignment of theirs. */
    public static final RelationshipType HAS_ASSIGNMENT = new RelationshipType("midpoint.has-assignment");
    /** An assignment and a role that the person has because of it, directly or through another role, as midPoint last computed it. */
    public static final RelationshipType GIVES = new RelationshipType("midpoint.gives");
    /** A person and a role that they have, directly or through another, as midPoint last computed it. */
    public static final RelationshipType HAS_ROLE = new RelationshipType("midpoint.has-role");
    public static final RelationshipType HAS_ACCOUNT = new RelationshipType("midpoint.has-account");
    /** A role and the group that midPoint keeps for it. */
    public static final RelationshipType PROJECTS_TO = new RelationshipType("midpoint.projects-to");

    public static final List<ObservedType> TYPES = List.of(PERSON, ROLE, ASSIGNMENT, ACCOUNT, DIRECTORY_GROUP, HAS_ASSIGNMENT, GIVES, HAS_ROLE,
            HAS_ACCOUNT, PROJECTS_TO);

    static final int DEFAULT_MAX_OBSERVATIONS = 500_000;
    static final int DEFAULT_MAX_REQUESTS = 20_000;
    static final int DEFAULT_PAGE_SIZE = 500;
    private static final Pattern USER = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._@-]{0,99}");
    private static final Pattern IDENTITY = Pattern.compile("[0-9a-f]{64}");

    private final SourceSystemKey source;
    private final String directory;
    private final Optional<String> expectedIdentity;
    private final int pageSize;
    private final int maxObservations;
    private final int maxRequests;
    private final Duration backoff;
    private final Clock clock;
    private final MidpointTransport transport;

    MidpointConnector(ConnectorConfiguration configuration, Clock clock, MidpointTransport transport, Duration backoff) throws ConnectorException {
        this.source = configuration.source();
        this.clock = clock;
        this.transport = transport;
        this.backoff = backoff;
        this.directory = configuration.requiredSetting("directory-resource").strip();
        if (!Question.OID.matcher(directory).matches()) {
            throw ConnectorException.configuration("setting.invalid-directory-resource");
        }
        this.expectedIdentity = configuration.setting("instance-identity").map(String::strip);
        if (expectedIdentity.isPresent() && !IDENTITY.matcher(expectedIdentity.get()).matches()) {
            throw ConnectorException.configuration("setting.invalid-instance-identity");
        }
        this.pageSize = intSetting(configuration, "page-size", DEFAULT_PAGE_SIZE, 1, 1000);
        this.maxObservations = intSetting(configuration, "max-observations", DEFAULT_MAX_OBSERVATIONS, 1, 5_000_000);
        this.maxRequests = intSetting(configuration, "max-requests", DEFAULT_MAX_REQUESTS, 1, 1_000_000);
    }

    /** The connector over HTTPS, with the reader's password read from {@code passwordFile}. */
    public static MidpointConnector https(ConnectorConfiguration configuration, Clock clock, Path passwordFile)
            throws ConnectorException, IOException, GeneralSecurityException {
        Duration timeout;
        try {
            timeout = Duration.parse(configuration.setting("request-timeout").orElse("PT60S").strip());
        } catch (DateTimeParseException e) {
            throw ConnectorException.configuration("setting.invalid-request-timeout");
        }
        if (timeout.compareTo(Duration.ofMillis(100)) < 0 || timeout.compareTo(Duration.ofMinutes(5)) > 0) {
            throw ConnectorException.configuration("setting.invalid-request-timeout");
        }
        String user = configuration.requiredSetting("user").strip();
        if (!USER.matcher(user).matches()) {
            throw ConnectorException.configuration("setting.invalid-user");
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
        MidpointTransport transport;
        try {
            transport = MidpointTransport.https(URI.create(configuration.requiredSetting("server").strip()), user, ca, passwordFile, timeout);
        } catch (IllegalArgumentException e) {
            throw ConnectorException.configuration("setting.invalid-server-or-password-file");
        }
        return new MidpointConnector(configuration, clock, transport, Duration.ofSeconds(1));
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
                "reads people, roles, assignments, and the accounts and groups that midPoint keeps of one directory"));
        m.put(Capability.PAGINATION, Support.supported("pages by position; each list is checked against midPoint's own count"));
        m.put(Capability.INCREMENTAL_DISCOVERY, Support.unsupported("midPoint's audit trail holds names and values, and its REST service does not give it"));
        m.put(Capability.DELETION_DETECTION, Support.unsupported("absence from a complete bracketed run is reported through coverage"));
        m.put(Capability.CHANGE_BRACKETING, Support.partial(
                "two whole readings compared type by type: a change made and undone between them is not seen"));
        m.put(Capability.POINT_IN_TIME_READ, Support.unsupported("midPoint offers no snapshot"));
        m.put(Capability.TRANSITIVE_MEMBERSHIP, Support.partial("the roles that a person has are midPoint's own last computation"));
        return new CapabilityDeclaration(m);
    }

    @Override
    public CoverageBoundary boundary() {
        return CoverageBoundary.wholeSource(source, TYPES);
    }

    @Override
    public Map<ObjectType, Set<String>> attributes() {
        Map<ObjectType, Set<String>> m = new LinkedHashMap<>();
        m.put(PERSON, Set.of("employee_number", "administrative_status", "effective_status", "created_at", "modified_at", "other_accounts"));
        m.put(ROLE, Set.of("name", "effective_status", "created_at", "modified_at"));
        m.put(ASSIGNMENT, Set.of("origin", "to_role", "effective_status", "created_at"));
        m.put(ACCOUNT, Set.of("directory_object_guid", "exists", "dead", "administrative_status"));
        m.put(DIRECTORY_GROUP, Set.of("directory_object_guid", "exists", "dead", "administrative_status"));
        return m;
    }

    @Override
    public HealthReport health() {
        try {
            api(clock.instant().plusSeconds(60)).self(Shape.of("-*"));
            return HealthReport.up(clock.instant());
        } catch (ConnectorException e) {
            return HealthReport.of(HealthStatus.DOWN, e.errorClass(), clock.instant());
        }
    }

    private MidpointApi api(Instant deadline) {
        return new MidpointApi(transport, clock, deadline, pageSize, maxRequests, backoff);
    }

    @Override
    public DiscoveryResult discoverFull(DiscoveryRequest request, ObservationSink sink) throws ConnectorException {
        MidpointApi api = api(request.deadline());
        First first = new First();
        new MidpointReader(api, directory, first).read();
        Second second = new Second(first);
        new MidpointReader(api, directory, second).read();

        CoveragePlan plan = new CoveragePlan(clock, ConsistencyClass.BRACKETED);
        plan.touch(Partition.SOURCE, TYPES);
        SourceLocator at = new SourceLocator("midpoint:" + directory);
        for (Record r : first.records) {
            switch (r) {
                case Found f -> plan.object(Partition.SOURCE, ref(f.end()), f.facts(), at, Set.of());
                case Edge e -> plan.relationship(Partition.SOURCE, e.type(), ref(e.from()), ref(e.to()), at,
                        first.objects.contains(e.from()) && first.objects.contains(e.to()) ? Set.of() : Set.of(Uncertainty.UNRESOLVED_REFERENCE));
            }
        }
        first.rejected.forEach((what, times) -> {
            plan.partial(Partition.SOURCE, what.type());
            plan.problem(new Problem(what.errorClass(), what.code(), Optional.of(new SourceLocator("midpoint:" + what.type().value())), times));
        });
        second.differences().forEach(type -> plan.weaken(Partition.SOURCE, type, ConsistencyClass.FUZZY));
        plan.emit(request.deadline(), sink);
        return new DiscoveryResult(plan.coverage(boundary()), plan.problems("midpoint.more-problems"), Optional.empty(), Optional.empty(),
                Optional.of(first.identity));
    }

    private SourceObjectRef ref(End end) {
        return new SourceObjectRef(source, end.type(), new NativeId(end.id()));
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

    /** What both readings keep: what could not be recorded, and the types whose list moved. */
    private abstract static class Reading implements Findings {
        final Map<Rejected, Long> rejected = new LinkedHashMap<>();
        final Set<ObservedType> moved = new HashSet<>();

        @Override
        public final void object(ObjectType type, String id, Facts facts) throws ConnectorException {
            add(new Found(new End(type, id), facts));
        }

        @Override
        public final void relationship(RelationshipType type, End from, End to) throws ConnectorException {
            add(new Edge(type, from, to));
        }

        abstract void add(Record r) throws ConnectorException;

        @Override
        public final void rejected(ObservedType type, ErrorClass errorClass, String code) {
            rejected.merge(new Rejected(type, errorClass, code), 1L, Long::sum);
        }

        @Override
        public final void moved(ObservedType type) {
            moved.add(type);
        }
    }

    /** The first reading: what will be reported. */
    private final class First extends Reading {
        final Set<Record> records = new LinkedHashSet<>();
        final Set<End> objects = new HashSet<>();
        String identity;

        @Override
        public void identity(String found) throws ConnectorException {
            identity = found;
            if (expectedIdentity.isPresent() && !expectedIdentity.get().equals(found)) {
                throw new ConnectorException(ErrorClass.CONFIGURATION, "midpoint.instance-mismatch");
            }
        }

        @Override
        void add(Record r) throws ConnectorException {
            if (r instanceof Found f && !objects.add(f.end()) || !records.add(r)) {
                moved.add(r.observed());
                return;
            }
            if (records.size() > maxObservations) {
                throw new ConnectorException(ErrorClass.LIMIT_EXCEEDED, "midpoint.too-many-observations");
            }
        }
    }

    /**
     * The second reading: it takes away from what the first one found. What is left was found once only, and what is not
     * there to be taken was new, or came twice. A count would let one that came twice stand for one that is missing.
     */
    private static final class Second extends Reading {
        private final First first;
        private final Set<Record> left;

        Second(First first) {
            this.first = first;
            this.left = new HashSet<>(first.records);
        }

        @Override
        public void identity(String found) throws ConnectorException {
            if (!first.identity.equals(found)) {
                throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "midpoint.instance-changed");
            }
        }

        @Override
        void add(Record r) {
            if (!left.remove(r)) {
                moved.add(r.observed());
            }
        }

        /** The types on which the readings disagree. */
        Set<ObservedType> differences() {
            Set<ObservedType> different = new HashSet<>(moved);
            different.addAll(first.moved);
            left.forEach(r -> different.add(r.observed()));
            for (Map<Rejected, Long> one : List.of(rejected, first.rejected)) {
                one.forEach((what, times) -> {
                    if (!times.equals(rejected.get(what)) || !times.equals(first.rejected.get(what))) {
                        different.add(what.type());
                    }
                });
            }
            return different;
        }
    }
}
