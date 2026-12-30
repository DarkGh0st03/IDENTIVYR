package io.identivyr.app.readplane.connector.postgresql;

import io.identivyr.app.readplane.connector.Attempts;
import io.identivyr.app.readplane.connector.CoveragePlan;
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
import io.identivyr.observation.InvalidObservationException;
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
import java.net.ConnectException;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import javax.net.ssl.SSLException;

/**
 * Read-only connector for the authorization metadata of one PostgreSQL database cluster (M1.3,
 * ADR-040 §3).
 *
 * <ul>
 *   <li><b>Boundary.</b> The {@code cluster} partition (roles, role memberships, databases and their
 *       privileges: the shared catalogs), one {@code database:<name>} partition per configured
 *       database (its schemas and default privileges) and one {@code schema:<db>.<schema>} partition
 *       per configured schema (its tables, views, materialized views, sequences, partitioned and
 *       foreign tables, their table and column privileges, and their row-level security policies).
 *       Databases and schemas are configured explicitly, in canonical form; the connector connects
 *       to no other database. Functions, types, languages, large objects, foreign servers,
 *       tablespaces and parameters are not observed (declared, not silently missing).
 *   <li><b>Identity.</b> Native ids are OIDs: cluster-wide for roles, memberships and databases,
 *       {@code <database oid>.<oid>} for database-local objects. A dropped and recreated object has
 *       a new OID. OIDs are 32-bit and may be reused after the OID counter wraps around (ADR-040 §3:
 *       a residual identity limitation). The source identity is the cluster's system identifier and
 *       the OIDs of the covered databases ({@code <system identifier>:<oid>.<oid>}), all readable
 *       without privilege: a different cluster, or a database dropped and recreated, is another
 *       source instance, which the core refuses for this source.
 *   <li><b>Faithful authorization metadata, no effective privileges.</b> Ownership, explicit ACL
 *       entries (grantee, grantor, privileges, grant options), column privileges, PUBLIC grants,
 *       default privileges, memberships with their ADMIN, INHERIT and SET options and grantor, and
 *       the role attributes (SUPERUSER, BYPASSRLS, ...). A NULL ACL ({@code acl_state=default}: the
 *       built-in defaults apply) is kept apart from an empty one ({@code empty}: no privilege, not
 *       even for the owner); the built-in defaults are never materialized as grants. Nothing is
 *       inherited, expanded or evaluated: a grant or a policy is a reference, not proven access.
 *   <li><b>Minimal content.</b> No row of any table, no SQL text of views, functions, policies or
 *       defaults, no password verifier, no setting value, no comment. A policy is kept as metadata
 *       only (command, permissive, roles, whether it has a USING or WITH CHECK expression).
 *   <li><b>Consistency.</b> Each database is read in one {@code REPEATABLE READ, READ ONLY}
 *       transaction: one snapshot for every catalog query on that connection, shared catalogs
 *       included. Every entry is read on one connection and is {@link ConsistencyClass#POINT_IN_TIME}
 *       for that snapshot only; the cluster partition is read on the first database that connects.
 *       Different databases are different snapshots: there is no atomicity across databases, and
 *       the run's class (the weakest of its entries) does not claim one. Every connection is checked
 *       to reach the same cluster (its system identifier, read in its own snapshot) and the
 *       configured database (its OID): a connection that reaches another cluster fails the run.
 *   <li><b>References across snapshots.</b> A role named by a database-local catalog (an owner, an
 *       ACL grantee or grantor, a default-privilege or policy role) is recorded as the native OID
 *       that catalog holds, in that database's snapshot. It counts as resolved only if the role
 *       exists in that same snapshot <em>and</em> was observed in this run's cluster partition
 *       (read in the first database's snapshot); otherwise the relationship carries
 *       {@link Uncertainty#UNRESOLVED_REFERENCE}, as it does for every role reference when the
 *       cluster partition could not be read. A resolved reference joins two snapshots: the role's
 *       attributes and memberships are as of the cluster partition's snapshot, not the database's.
 *   <li><b>Safeguard.</b> A read-only transaction is a safeguard, not the boundary: the target's own
 *       authorization of the discovery role is.
 *   <li><b>Least privilege, checked.</b> The connector refuses to run with an identity that is a
 *       superuser, may create roles or databases, replicate, bypass row-level security, is a member of
 *       any role, owns any object, or may create in a covered database or schema.
 *   <li><b>Unsupported, declared.</b> Incremental discovery (no change stream is read; FR-008 stays
 *       partial), deletion events, change bracketing, transitive membership.
 * </ul>
 */
public final class PostgresqlConnector implements Connector {

    public static final String TYPE = "postgresql";
    public static final String VERSION = "0.1.0";

    public static final ObjectType ROLE = new ObjectType("pg.role");
    public static final ObjectType MEMBERSHIP = new ObjectType("pg.membership");
    public static final ObjectType DATABASE = new ObjectType("pg.database");
    public static final ObjectType SCHEMA = new ObjectType("pg.schema");
    public static final ObjectType DEFAULT_ACL = new ObjectType("pg.default-acl");
    public static final ObjectType RELATION = new ObjectType("pg.relation");
    public static final ObjectType POLICY = new ObjectType("pg.policy");
    public static final ObjectType ACL_ENTRY = new ObjectType("pg.acl-entry");
    public static final RelationshipType MEMBER = new RelationshipType("pg.member");
    public static final RelationshipType GRANTED_ROLE = new RelationshipType("pg.granted-role");
    public static final RelationshipType GRANTED_BY = new RelationshipType("pg.granted-by");
    public static final RelationshipType OWNED_BY = new RelationshipType("pg.owned-by");
    public static final RelationshipType ACL_ON = new RelationshipType("pg.acl-on");
    public static final RelationshipType ACL_GRANTEE = new RelationshipType("pg.acl-grantee");
    public static final RelationshipType ACL_GRANTOR = new RelationshipType("pg.acl-grantor");
    public static final RelationshipType DEFAULT_FOR_ROLE = new RelationshipType("pg.default-for-role");
    public static final RelationshipType POLICY_ON = new RelationshipType("pg.policy-on");
    public static final RelationshipType POLICY_ROLE = new RelationshipType("pg.policy-role");

    public static final List<ObservedType> CLUSTER_TYPES = List.of(ROLE, MEMBERSHIP, DATABASE, ACL_ENTRY, MEMBER,
            GRANTED_ROLE, GRANTED_BY, OWNED_BY, ACL_ON, ACL_GRANTEE, ACL_GRANTOR);
    public static final List<ObservedType> DATABASE_TYPES = List.of(SCHEMA, DEFAULT_ACL, ACL_ENTRY, OWNED_BY, ACL_ON,
            ACL_GRANTEE, ACL_GRANTOR, DEFAULT_FOR_ROLE);
    public static final List<ObservedType> SCHEMA_TYPES = List.of(RELATION, POLICY, ACL_ENTRY, OWNED_BY, ACL_ON,
            ACL_GRANTEE, ACL_GRANTOR, POLICY_ON, POLICY_ROLE);

    /** The client certificate (PEM) and its unencrypted PKCS #8 key (DER), in the credential directory. */
    public static final String CLIENT_CERTIFICATE = "postgresql_client.pem";
    public static final String CLIENT_KEY = "postgresql_client.pk8";

    static final int MAX_DATABASES = 8;
    static final int MAX_SCHEMAS = 48;
    static final int DEFAULT_MAX_OBJECTS = 50_000;
    static final int MIN_SERVER_VERSION = 160000;
    private static final Pattern IDENTIFIER = Pattern.compile(Partition.IDENTIFIER);
    private static final Pattern HOST = Pattern.compile("[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?");
    private static final Pattern SYSTEM_IDENTIFIER = Pattern.compile("[0-9]{1,20}");
    /** Predefined roles whose membership would give the discovery identity more than catalog reads. */
    static final List<String> FORBIDDEN_PREDEFINED_ROLES = List.of("pg_read_all_data", "pg_write_all_data",
            "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program", "pg_read_all_settings",
            "pg_read_all_stats", "pg_stat_scan_tables", "pg_monitor", "pg_signal_backend", "pg_signal_autovacuum_worker",
            "pg_checkpoint", "pg_maintain", "pg_create_subscription", "pg_use_reserved_connections", "pg_database_owner");
    private static final Set<String> SYSTEM_SCHEMAS = Set.of("pg_catalog", "information_schema", "pg_toast");

    /** Opens a connection to one database of the configured cluster. */
    @FunctionalInterface
    public interface Connections {
        Connection open(String database) throws SQLException;
    }

    private final SourceSystemKey source;
    private final List<String> databases;
    private final Map<String, List<String>> schemas;
    private final int maxObjects;
    private final Duration statementTimeout;
    private final Optional<String> expectedSystem;
    private final Clock clock;
    private final Connections connections;
    private final List<Duration> waits;

    public PostgresqlConnector(ConnectorConfiguration configuration, Clock clock, Connections connections)
            throws ConnectorException {
        this(configuration, clock, connections, Attempts.WAITS);
    }

    PostgresqlConnector(ConnectorConfiguration configuration, Clock clock, Connections connections, List<Duration> waits)
            throws ConnectorException {
        this.waits = waits;
        this.source = configuration.source();
        this.clock = clock;
        this.connections = connections;
        TreeSet<String> dbs = new TreeSet<>();
        for (String name : configuration.requiredSetting("databases").split(",", -1)) {
            String n = name.strip();
            if (!IDENTIFIER.matcher(n).matches() || !dbs.add(n)) {
                throw ConnectorException.configuration("setting.invalid-databases");
            }
        }
        if (dbs.isEmpty() || dbs.size() > MAX_DATABASES) {
            throw ConnectorException.configuration("setting.invalid-databases");
        }
        this.databases = List.copyOf(dbs);
        Map<String, TreeSet<String>> bySchema = new TreeMap<>();
        dbs.forEach(d -> bySchema.put(d, new TreeSet<>()));
        int count = 0;
        String configured = configuration.setting("schemas").orElse("").strip();
        if (!configured.isEmpty()) {
            for (String qualified : configured.split(",", -1)) {
                String[] parts = qualified.strip().split("\\.", -1);
                if (parts.length != 2 || !IDENTIFIER.matcher(parts[0]).matches() || !IDENTIFIER.matcher(parts[1]).matches()
                        || !bySchema.containsKey(parts[0]) || !bySchema.get(parts[0]).add(parts[1])) {
                    throw ConnectorException.configuration("setting.invalid-schemas");
                }
                count++;
            }
        }
        if (count > MAX_SCHEMAS) {
            throw ConnectorException.configuration("setting.invalid-schemas");
        }
        Map<String, List<String>> s = new TreeMap<>();
        bySchema.forEach((d, names) -> s.put(d, List.copyOf(names)));
        this.schemas = java.util.Collections.unmodifiableMap(s);
        this.maxObjects = intSetting(configuration, "max-objects", DEFAULT_MAX_OBJECTS, 1, 1_000_000);
        this.statementTimeout = duration(configuration, "statement-timeout", Duration.ofSeconds(60));
        this.expectedSystem = configuration.setting("system-identifier").map(String::strip);
        if (expectedSystem.isPresent() && !SYSTEM_IDENTIFIER.matcher(expectedSystem.get()).matches()) {
            throw ConnectorException.configuration("setting.invalid-system-identifier");
        }
    }

    /**
     * TLS connections with client certificate authentication: settings {@code host} (the name the
     * server certificate must carry), {@code port} (default 5432), {@code user} (the discovery role),
     * {@code ca-file} (the target's CA, PEM, absolute path) and {@code connect-timeout} (ISO-8601,
     * default PT10S); the certificate and key are files of the credential directory. Always
     * {@code sslmode=verify-full}: the CA and the host name are verified, and there is no setting to
     * relax either. No password is ever sent: a server that asks for one is refused by the driver.
     */
    public static Connections tls(ConnectorConfiguration configuration, Path certificate, Path key) throws ConnectorException {
        String host = configuration.requiredSetting("host").strip();
        String user = configuration.requiredSetting("user").strip();
        int port = intSetting(configuration, "port", 5432, 1, 65535);
        Path ca;
        try {
            ca = Path.of(configuration.requiredSetting("ca-file"));
        } catch (IllegalArgumentException e) {
            throw ConnectorException.configuration("setting.invalid-ca-file");
        }
        Duration connect = duration(configuration, "connect-timeout", Duration.ofSeconds(10));
        if (!HOST.matcher(host).matches()) {
            throw ConnectorException.configuration("setting.invalid-host");
        }
        if (!IDENTIFIER.matcher(user).matches()) {
            throw ConnectorException.configuration("setting.invalid-user");
        }
        if (!ca.isAbsolute() || !certificate.isAbsolute() || !key.isAbsolute()) {
            throw ConnectorException.configuration("setting.invalid-ca-file");
        }
        long seconds = Math.max(1, connect.toSeconds());
        org.postgresql.Driver driver = new org.postgresql.Driver();
        return database -> {
            Properties p = new Properties();
            p.setProperty("user", user);
            p.setProperty("ssl", "true");
            p.setProperty("sslmode", "verify-full");
            p.setProperty("sslrootcert", ca.toString());
            p.setProperty("sslcert", certificate.toString());
            p.setProperty("sslkey", key.toString());
            p.setProperty("gssEncMode", "disable");
            p.setProperty("connectTimeout", Long.toString(seconds));
            p.setProperty("loginTimeout", Long.toString(seconds));
            p.setProperty("socketTimeout", Long.toString(seconds + 120));
            p.setProperty("readOnly", "true");
            p.setProperty("readOnlyMode", "always");
            p.setProperty("ApplicationName", "identivyr-discovery");
            p.setProperty("tcpKeepAlive", "true");
            Connection c = driver.connect("jdbc:postgresql://" + host + ":" + port + "/" + database, p);
            if (c == null) {
                throw new SQLException("the driver refused the connection URL", "08001");
            }
            return c;
        };
    }

    private static int intSetting(ConnectorConfiguration c, String name, int fallback, int min, int max)
            throws ConnectorException {
        Optional<String> value = c.setting(name);
        if (value.isEmpty()) {
            return fallback;
        }
        try {
            int v = Integer.parseInt(value.get().strip());
            if (v < min || v > max) {
                throw ConnectorException.configuration("setting.invalid-" + name);
            }
            return v;
        } catch (NumberFormatException e) {
            throw ConnectorException.configuration("setting.invalid-" + name);
        }
    }

    private static Duration duration(ConnectorConfiguration c, String name, Duration fallback) throws ConnectorException {
        try {
            Duration d = c.setting(name).map(String::strip).map(Duration::parse).orElse(fallback);
            if (d.isNegative() || d.isZero() || d.compareTo(Duration.ofMinutes(10)) > 0) {
                throw ConnectorException.configuration("setting.invalid-" + name);
            }
            return d;
        } catch (DateTimeParseException e) {
            throw ConnectorException.configuration("setting.invalid-" + name);
        }
    }

    @Override
    public ConnectorDescriptor descriptor() {
        return new ConnectorDescriptor(TYPE, VERSION);
    }

    @Override
    public CapabilityDeclaration capabilities() {
        Map<Capability, Support> m = new EnumMap<>(Capability.class);
        m.put(Capability.FULL_DISCOVERY, Support.supported(
                "reads the shared catalogs, and the schemas, relations, privileges and policies of each configured database and schema"));
        m.put(Capability.PAGINATION, Support.unsupported("catalog queries are bounded by max-objects, not paged"));
        m.put(Capability.INCREMENTAL_DISCOVERY, Support.unsupported(
                "no change stream is read: catalogs have no change marker usable by an unprivileged role"));
        m.put(Capability.DELETION_DETECTION, Support.unsupported(
                "absence from a complete read is reported through coverage, never as a deletion"));
        m.put(Capability.CHANGE_BRACKETING, Support.unsupported("each database is read from one snapshot instead"));
        m.put(Capability.POINT_IN_TIME_READ, Support.partial(
                "per database: one repeatable-read snapshot per connection; none across databases"));
        m.put(Capability.TRANSITIVE_MEMBERSHIP, Support.unsupported(
                "memberships are reported as granted, with their options; never expanded"));
        return new CapabilityDeclaration(m);
    }

    @Override
    public CoverageBoundary boundary() {
        List<CoverageBoundary.PartitionScope> scopes = new ArrayList<>();
        scopes.add(new CoverageBoundary.PartitionScope(Partition.CLUSTER, CLUSTER_TYPES));
        for (String db : databases) {
            scopes.add(new CoverageBoundary.PartitionScope(Partition.database(db), DATABASE_TYPES));
            for (String schema : schemas.get(db)) {
                scopes.add(new CoverageBoundary.PartitionScope(Partition.schema(db, schema), SCHEMA_TYPES));
            }
        }
        return new CoverageBoundary(source, scopes, List.of());
    }

    @Override
    public Map<ObjectType, Set<String>> attributes() {
        Map<ObjectType, Set<String>> m = new LinkedHashMap<>();
        m.put(ROLE, Set.of("name", "superuser", "inherit", "create_role", "create_db", "can_login", "replication",
                "bypass_rls", "connection_limit", "valid_until", "predefined"));
        m.put(MEMBERSHIP, Set.of("admin_option", "inherit_option", "set_option"));
        m.put(DATABASE, Set.of("name", "allow_connections", "is_template", "connection_limit", "acl_state"));
        m.put(ACL_ENTRY, Set.of("object_kind", "database", "privileges", "grantable", "grantee_public", "column",
                "column_number", "default_object_type"));
        m.put(SCHEMA, Set.of("database", "name", "acl_state", "system"));
        m.put(DEFAULT_ACL, Set.of("database", "object_type", "schema", "acl_state"));
        m.put(RELATION, Set.of("database", "schema", "name", "kind", "row_security", "force_row_security", "acl_state",
                "is_partition"));
        m.put(POLICY, Set.of("database", "schema", "relation", "name", "command", "permissive", "applies_to_public",
                "role_count", "has_using", "has_with_check"));
        return m;
    }

    @Override
    public HealthReport health() {
        try (Connection c = connections.open(databases.get(0))) {
            try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT 1")) {
                r.next();
            }
            return HealthReport.up(clock.instant());
        } catch (SQLException e) {
            Failure f = Failure.of(e);
            return HealthReport.of(f.errorClass() == ErrorClass.AUTHORIZATION ? HealthStatus.DEGRADED : HealthStatus.DOWN,
                    f.errorClass(), clock.instant());
        } catch (RuntimeException e) {
            return HealthReport.of(HealthStatus.DOWN, ErrorClass.CONFIGURATION, clock.instant());
        }
    }

    // --- Discovery ------------------------------------------------------------------------------

    /** A classified SQL failure; never the server's message (it may quote values). */
    record Failure(ErrorClass errorClass, String code) {

        static Failure of(SQLException e) {
            for (Throwable t = e; t != null; t = t.getCause()) {
                if (t instanceof SSLException) {
                    return new Failure(ErrorClass.AUTHENTICATION, "postgresql.tls-failed");
                }
            }
            String state = e.getSQLState() == null ? "" : e.getSQLState();
            if (state.startsWith("28")) {
                return new Failure(ErrorClass.AUTHENTICATION, "postgresql.authentication-failed");
            }
            if (state.equals("42501")) {
                return new Failure(ErrorClass.AUTHORIZATION, "postgresql.permission-denied");
            }
            if (state.equals("3D000")) {
                return new Failure(ErrorClass.CONFIGURATION, "postgresql.database-not-found");
            }
            if (state.equals("57014")) {
                return new Failure(ErrorClass.TIMEOUT, "postgresql.statement-timeout");
            }
            if (state.equals("53300")) {
                // All the server's slots, or the connection limit of the role or of the database.
                return new Failure(ErrorClass.UNAVAILABLE, "postgresql.too-many-connections");
            }
            if (state.equals("57P03")) {
                return new Failure(ErrorClass.UNAVAILABLE, "postgresql.starting-or-stopping");
            }
            if (state.startsWith("08") || state.startsWith("53") || state.startsWith("57P")) {
                return new Failure(ErrorClass.UNAVAILABLE, "postgresql.unavailable");
            }
            return new Failure(ErrorClass.INVALID_SOURCE_DATA, "postgresql.query-failed");
        }

        /** Whether a login refused with this may succeed later with nothing changed: no free connection, or no server yet. */
        static boolean temporary(SQLException e) {
            return "53300".equals(e.getSQLState()) || "57P03".equals(e.getSQLState()) || e.getCause() instanceof ConnectException;
        }
    }

    /**
     * Opens a connection, asking again only after a temporary refusal. A connection lost later is not opened again: its
     * snapshot is gone, and what was read from it cannot be joined to another one.
     */
    private Connection open(String database, Attempts attempts) throws SQLException {
        while (true) {
            try {
                Connection c = connections.open(database);
                attempts.answered();
                return c;
            } catch (SQLException e) {
                if (!Failure.temporary(e) || !attempts.again()) {
                    throw e;
                }
            }
        }
    }

    @Override
    public DiscoveryResult discoverFull(DiscoveryRequest request, ObservationSink sink) throws ConnectorException {
        CoveragePlan plan = new CoveragePlan(clock, ConsistencyClass.POINT_IN_TIME);
        Identity identity = null;
        boolean clusterAttempted = false;
        Set<Long> roles = null;
        List<String> versions = new ArrayList<>();
        Failure lastFailure = null;
        Attempts attempts = new Attempts(clock, request.deadline(), waits);
        for (String db : databases) {
            Map<Partition, List<ObservedType>> own = new LinkedHashMap<>();
            own.put(Partition.database(db), DATABASE_TYPES);
            schemas.get(db).forEach(s -> own.put(Partition.schema(db, s), SCHEMA_TYPES));
            try (Connection c = open(db, attempts)) {
                Snapshot snapshot = begin(c);
                if (identity == null) {
                    identity = readIdentity(c);
                }
                if (!identity.systemIdentifier.equals(snapshot.systemIdentifier)) {
                    // Another cluster behind the same name (failover, DNS, a proxy): nothing it shows
                    // belongs to this source instance.
                    throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "postgresql.cluster-changed");
                }
                Long dbOid = identity.databases.get(db);
                if (dbOid == null) {
                    throw new ConnectorException(ErrorClass.CONFIGURATION, "postgresql.database-not-found");
                }
                if (dbOid != snapshot.databaseOid) {
                    throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "postgresql.database-changed");
                }
                checkLocalPrivileges(c);
                if (!clusterAttempted) {
                    // The shared catalogs, once, in the snapshot of the first database that connects.
                    clusterAttempted = true;
                    roles = guarded(c, plan, Partition.CLUSTER, CLUSTER_TYPES, () -> readCluster(c, plan));
                }
                Set<Long> known = resolvable(roles, roleOids(c));
                guarded(c, plan, Partition.database(db), DATABASE_TYPES, () -> {
                    readDatabase(c, plan, db, dbOid, known);
                    return Boolean.TRUE;
                });
                for (String schema : schemas.get(db)) {
                    guarded(c, plan, Partition.schema(db, schema), SCHEMA_TYPES, () -> {
                        readSchema(c, plan, db, dbOid, schema, known);
                        return Boolean.TRUE;
                    });
                }
                versions.add(db + "=xmin:" + snapshot.xmin);
                c.rollback();
            } catch (SQLException e) {
                Failure f = Failure.of(e);
                lastFailure = f;
                plan.problem(Problem.at(f.errorClass(), f.code(), new SourceLocator("postgresql:" + db)));
                own.forEach(plan::fail);
            }
        }
        if (identity == null) {
            // Not one database could be read: there is no source identity to report.
            Failure f = lastFailure == null ? new Failure(ErrorClass.UNAVAILABLE, "postgresql.unavailable") : lastFailure;
            throw new ConnectorException(f.errorClass(), f.code());
        }
        if (!clusterAttempted) {
            plan.fail(Partition.CLUSTER, CLUSTER_TYPES);
        }
        StringBuilder sourceIdentity = new StringBuilder(identity.systemIdentifier).append(':');
        for (int i = 0; i < databases.size(); i++) {
            Long oid = identity.databases.get(databases.get(i));
            if (oid == null) {
                throw new ConnectorException(ErrorClass.CONFIGURATION, "postgresql.database-not-found");
            }
            sourceIdentity.append(i == 0 ? "" : ".").append(oid);
        }
        plan.emit(request.deadline(), sink);
        String version = "server=" + identity.serverVersion + (versions.isEmpty() ? "" : ";" + String.join(";", versions));
        return new DiscoveryResult(plan.coverage(boundary()), plan.problems("postgresql.more-problems"), Optional.empty(),
                Optional.of(version), Optional.of(sourceIdentity.toString()));
    }

    @FunctionalInterface
    private interface SqlWork<T> {
        T run() throws SQLException;
    }

    /**
     * Runs one partition's reads inside a savepoint of the database's transaction: a failure fails
     * that partition only and the snapshot stays the same for the next one.
     */
    private static <T> T guarded(Connection c, CoveragePlan plan, Partition p, List<ObservedType> types, SqlWork<T> work)
            throws SQLException {
        Savepoint savepoint = c.setSavepoint();
        try {
            T result = work.run();
            c.releaseSavepoint(savepoint);
            return result;
        } catch (SQLException e) {
            Failure f = Failure.of(e);
            plan.problem(Problem.at(f.errorClass(), f.code(), new SourceLocator("postgresql:" + p.value())));
            plan.fail(p, types);
            c.rollback(savepoint);
            return null;
        }
    }

    private record Snapshot(long databaseOid, String xmin, String systemIdentifier) {
    }

    /** Opens the read-only, repeatable-read transaction and checks that it is one. */
    private Snapshot begin(Connection c) throws SQLException, ConnectorException {
        c.setAutoCommit(false);
        try (Statement s = c.createStatement()) {
            s.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY");
            s.execute("SET LOCAL statement_timeout = " + statementTimeout.toMillis());
            s.execute("SET LOCAL lock_timeout = 5000");
            try (ResultSet r = s.executeQuery("SELECT current_setting('transaction_isolation'), "
                    + "current_setting('transaction_read_only'), (SELECT d.oid FROM pg_catalog.pg_database d "
                    + "WHERE d.datname = pg_catalog.current_database()), pg_catalog.pg_snapshot_xmin(pg_catalog.pg_current_snapshot())::text, "
                    + "(SELECT system_identifier FROM pg_catalog.pg_control_system())::text")) {
                r.next();
                if (!"repeatable read".equals(r.getString(1)) || !"on".equals(r.getString(2))) {
                    throw new ConnectorException(ErrorClass.INTERNAL, "postgresql.transaction-not-read-only");
                }
                return new Snapshot(r.getLong(3), r.getString(4), r.getString(5));
            }
        }
    }

    // --- Shared catalogs ----------------------------------------------------------------------

    /** The cluster's identity: system identifier, server version and the OIDs of its databases. */
    private static final class Identity {
        String systemIdentifier;
        int serverVersion;
        final Map<String, Long> databases = new TreeMap<>();
    }

    private Identity readIdentity(Connection c) throws SQLException, ConnectorException {
        Identity identity = new Identity();
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                "SELECT (SELECT system_identifier FROM pg_catalog.pg_control_system())::text, "
                        + "current_setting('server_version_num')::int")) {
            r.next();
            identity.systemIdentifier = r.getString(1);
            identity.serverVersion = r.getInt(2);
        }
        if (identity.serverVersion < MIN_SERVER_VERSION) {
            throw new ConnectorException(ErrorClass.UNSUPPORTED, "postgresql.unsupported-version");
        }
        if (identity.systemIdentifier == null || !SYSTEM_IDENTIFIER.matcher(identity.systemIdentifier).matches()) {
            throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "postgresql.system-identifier");
        }
        if (expectedSystem.isPresent() && !expectedSystem.get().equals(identity.systemIdentifier)) {
            throw new ConnectorException(ErrorClass.CONFIGURATION, "postgresql.cluster-mismatch");
        }
        checkIdentity(c);
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT d.datname, d.oid FROM pg_catalog.pg_database d")) {
            while (r.next()) {
                identity.databases.put(r.getString(1), r.getLong(2));
            }
        }
        return identity;
    }

    /** Plans the shared catalogs; returns the role OIDs observed. */
    private Set<Long> readCluster(Connection c, CoveragePlan plan) throws SQLException {
        Partition p = Partition.CLUSTER;
        plan.touch(p, CLUSTER_TYPES);

        Set<Long> roles = new HashSet<>();
        query(c, "SELECT r.oid, r.rolname, r.rolsuper, r.rolinherit, r.rolcreaterole, r.rolcreatedb, r.rolcanlogin, "
                + "r.rolreplication, r.rolbypassrls, r.rolconnlimit, CASE WHEN r.rolvaliduntil IS NULL THEN NULL "
                + "WHEN pg_catalog.isfinite(r.rolvaliduntil) THEN pg_catalog.to_char(r.rolvaliduntil AT TIME ZONE 'UTC', "
                + "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') ELSE r.rolvaliduntil::text END "
                + "FROM pg_catalog.pg_roles r ORDER BY r.oid LIMIT ?", List.of(), plan, p, ROLE, r -> {
                    long oid = r.getLong(1);
                    Map<String, String> f = new TreeMap<>();
                    f.put("name", r.getString(2));
                    f.put("superuser", bool(r, 3));
                    f.put("inherit", bool(r, 4));
                    f.put("create_role", bool(r, 5));
                    f.put("create_db", bool(r, 6));
                    f.put("can_login", bool(r, 7));
                    f.put("replication", bool(r, 8));
                    f.put("bypass_rls", bool(r, 9));
                    f.put("connection_limit", Integer.toString(r.getInt(10)));
                    Optional.ofNullable(r.getString(11)).ifPresent(v -> f.put("valid_until", v));
                    f.put("predefined", Boolean.toString(oid < 16384));
                    plan.object(p, ref(ROLE, Long.toString(oid)), Facts.of(f), at("cluster", "pg_authid", oid), Set.of());
                    roles.add(oid);
                });

        query(c, "SELECT m.oid, m.roleid, m.member, m.grantor, m.admin_option, m.inherit_option, m.set_option "
                + "FROM pg_catalog.pg_auth_members m ORDER BY m.oid LIMIT ?", List.of(), plan, p, MEMBERSHIP, r -> {
                    long oid = r.getLong(1);
                    SourceObjectRef membership = ref(MEMBERSHIP, Long.toString(oid));
                    SourceLocator at = at("cluster", "pg_auth_members", oid);
                    plan.object(p, membership, Facts.of(Map.of("admin_option", bool(r, 5), "inherit_option", bool(r, 6),
                            "set_option", bool(r, 7))), at, Set.of());
                    plan.relationship(p, GRANTED_ROLE, membership, ref(ROLE, Long.toString(r.getLong(2))), at, unresolved(roles, r.getLong(2)));
                    plan.relationship(p, MEMBER, membership, ref(ROLE, Long.toString(r.getLong(3))), at, unresolved(roles, r.getLong(3)));
                    plan.relationship(p, GRANTED_BY, membership, ref(ROLE, Long.toString(r.getLong(4))), at, unresolved(roles, r.getLong(4)));
                });

        query(c, "SELECT d.oid, d.datname, d.datdba, d.datallowconn, d.datistemplate, d.datconnlimit, "
                + "CASE WHEN d.datacl IS NULL THEN 'default' WHEN pg_catalog.cardinality(d.datacl) = 0 THEN 'empty' ELSE 'explicit' END "
                + "FROM pg_catalog.pg_database d ORDER BY d.oid LIMIT ?", List.of(), plan, p, DATABASE, r -> {
                    long oid = r.getLong(1);
                    SourceObjectRef db = ref(DATABASE, Long.toString(oid));
                    SourceLocator at = at("cluster", "pg_database", oid);
                    plan.object(p, db, Facts.of(Map.of("name", r.getString(2), "allow_connections", bool(r, 4),
                            "is_template", bool(r, 5), "connection_limit", Integer.toString(r.getInt(6)),
                            "acl_state", r.getString(7))), at, Set.of());
                    plan.relationship(p, OWNED_BY, db, ref(ROLE, Long.toString(r.getLong(3))), at, unresolved(roles, r.getLong(3)));
                });
        acl(c, plan, p, "SELECT d.oid, 0, a.grantor, a.grantee, a.privilege_type, a.is_grantable, NULL, NULL "
                + "FROM pg_catalog.pg_database d CROSS JOIN LATERAL pg_catalog.aclexplode(d.datacl) a "
                + "ORDER BY d.oid, a.grantee, a.grantor, a.privilege_type LIMIT ?", List.of(), "database", null, null, roles);
        return roles;
    }

    /** Refuses an over-privileged discovery identity (defence in depth; the target enforces). */
    private void checkIdentity(Connection c) throws SQLException, ConnectorException {
        StringBuilder forbidden = new StringBuilder();
        for (String role : FORBIDDEN_PREDEFINED_ROLES) {
            forbidden.append(forbidden.isEmpty() ? "" : ",").append("'").append(role).append("'");
        }
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                "SELECT r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls, "
                        + "EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member = r.oid), "
                        + "EXISTS (SELECT 1 FROM pg_catalog.unnest(ARRAY[" + forbidden + "]) p(name) "
                        + "WHERE pg_catalog.to_regrole(p.name) IS NOT NULL AND pg_catalog.pg_has_role(r.oid, p.name, 'MEMBER')), "
                        + "EXISTS (SELECT 1 FROM pg_catalog.pg_database d WHERE d.datdba = r.oid) "
                        + "FROM pg_catalog.pg_roles r WHERE r.rolname = current_user")) {
            if (!r.next() || r.getBoolean(1) || r.getBoolean(2) || r.getBoolean(3) || r.getBoolean(4)) {
                throw new ConnectorException(ErrorClass.CONFIGURATION, "postgresql.over-privileged-identity");
            }
        }
    }

    /** Refuses an identity that owns objects of, or may create in, the database it reads. */
    private void checkLocalPrivileges(Connection c) throws SQLException, ConnectorException {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                "SELECT pg_catalog.has_database_privilege(current_user, pg_catalog.current_database(), 'CREATE') "
                        + "OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user) "
                        + "OR pg_catalog.has_schema_privilege(current_user, n.oid, 'CREATE')) "
                        + "OR EXISTS (SELECT 1 FROM pg_catalog.pg_class k WHERE k.relowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user)) "
                        + "OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc f WHERE f.proowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user))")) {
            r.next();
            if (r.getBoolean(1)) {
                throw new ConnectorException(ErrorClass.CONFIGURATION, "postgresql.over-privileged-identity");
            }
        }
    }

    // --- Database-local catalogs --------------------------------------------------------------

    private void readDatabase(Connection c, CoveragePlan plan, String db, long dbOid, Set<Long> roles) throws SQLException {
        Partition p = Partition.database(db);
        plan.touch(p, DATABASE_TYPES);
        query(c, "SELECT n.oid, n.nspname, n.nspowner, CASE WHEN n.nspacl IS NULL THEN 'default' "
                + "WHEN pg_catalog.cardinality(n.nspacl) = 0 THEN 'empty' ELSE 'explicit' END FROM pg_catalog.pg_namespace n "
                + "WHERE n.nspname !~ '^pg_(toast_)?temp_[0-9]+$' ORDER BY n.oid LIMIT ?", List.of(), plan, p, SCHEMA, r -> {
                    long oid = r.getLong(1);
                    String name = r.getString(2);
                    SourceObjectRef schema = ref(SCHEMA, dbOid + "." + oid);
                    SourceLocator at = at(db, "pg_namespace", oid);
                    plan.object(p, schema, Facts.of(Map.of("database", db, "name", name, "acl_state", r.getString(4),
                            "system", Boolean.toString(SYSTEM_SCHEMAS.contains(name)))), at, Set.of());
                    plan.relationship(p, OWNED_BY, schema, ref(ROLE, Long.toString(r.getLong(3))), at, unresolved(roles, r.getLong(3)));
                });
        acl(c, plan, p, "SELECT n.oid, 0, a.grantor, a.grantee, a.privilege_type, a.is_grantable, NULL, NULL "
                + "FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL pg_catalog.aclexplode(n.nspacl) a "
                + "WHERE n.nspname !~ '^pg_(toast_)?temp_[0-9]+$' ORDER BY n.oid, a.grantee, a.grantor, a.privilege_type LIMIT ?",
                List.of(), "schema", db, dbOid, roles);
        query(c, "SELECT d.oid, d.defaclrole, d.defaclobjtype::text, n.nspname, CASE WHEN pg_catalog.cardinality(d.defaclacl) = 0 "
                + "THEN 'empty' ELSE 'explicit' END FROM pg_catalog.pg_default_acl d LEFT JOIN pg_catalog.pg_namespace n "
                + "ON n.oid = d.defaclnamespace ORDER BY d.oid LIMIT ?", List.of(), plan, p, DEFAULT_ACL, r -> {
                    long oid = r.getLong(1);
                    SourceObjectRef def = ref(DEFAULT_ACL, dbOid + "." + oid);
                    SourceLocator at = at(db, "pg_default_acl", oid);
                    Map<String, String> f = new TreeMap<>();
                    f.put("database", db);
                    f.put("object_type", defaultObjectType(r.getString(3)));
                    Optional.ofNullable(r.getString(4)).ifPresent(v -> f.put("schema", v));
                    f.put("acl_state", r.getString(5));
                    plan.object(p, def, Facts.of(f), at, Set.of());
                    plan.relationship(p, DEFAULT_FOR_ROLE, def, ref(ROLE, Long.toString(r.getLong(2))), at, unresolved(roles, r.getLong(2)));
                });
        acl(c, plan, p, "SELECT d.oid, 0, a.grantor, a.grantee, a.privilege_type, a.is_grantable, NULL, d.defaclobjtype::text "
                + "FROM pg_catalog.pg_default_acl d CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a "
                + "ORDER BY d.oid, a.grantee, a.grantor, a.privilege_type LIMIT ?", List.of(), "default", db, dbOid, roles);
    }

    private void readSchema(Connection c, CoveragePlan plan, String db, long dbOid, String schema, Set<Long> roles)
            throws SQLException {
        Partition p = Partition.schema(db, schema);
        boolean exists;
        try (PreparedStatement s = c.prepareStatement("SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = ?)")) {
            s.setString(1, schema);
            try (ResultSet r = s.executeQuery()) {
                r.next();
                exists = r.getBoolean(1);
            }
        }
        if (!exists) {
            plan.problem(Problem.at(ErrorClass.CONFIGURATION, "postgresql.schema-not-found", new SourceLocator("postgresql:" + db)));
            plan.fail(p, SCHEMA_TYPES);
            return;
        }
        plan.touch(p, SCHEMA_TYPES);
        List<Object> args = List.of(schema);
        Map<Long, String> relationNames = new TreeMap<>();
        query(c, "SELECT k.oid, k.relname, k.relkind::text, k.relowner, k.relrowsecurity, k.relforcerowsecurity, "
                + "CASE WHEN k.relacl IS NULL THEN 'default' WHEN pg_catalog.cardinality(k.relacl) = 0 THEN 'empty' ELSE 'explicit' END, "
                + "k.relispartition FROM pg_catalog.pg_class k JOIN pg_catalog.pg_namespace n ON n.oid = k.relnamespace "
                + "WHERE n.nspname = ? AND k.relkind IN ('r', 'v', 'm', 'S', 'p', 'f') ORDER BY k.oid LIMIT ?", args, plan, p, RELATION, r -> {
                    long oid = r.getLong(1);
                    SourceObjectRef relation = ref(RELATION, dbOid + "." + oid);
                    SourceLocator at = at(db, "pg_class", oid);
                    plan.object(p, relation, Facts.of(Map.of("database", db, "schema", schema, "name", r.getString(2),
                            "kind", relationKind(r.getString(3)), "row_security", bool(r, 5), "force_row_security", bool(r, 6),
                            "acl_state", r.getString(7), "is_partition", bool(r, 8))), at, Set.of());
                    plan.relationship(p, OWNED_BY, relation, ref(ROLE, Long.toString(r.getLong(4))), at, unresolved(roles, r.getLong(4)));
                    relationNames.put(oid, r.getString(2));
                });
        acl(c, plan, p, "SELECT k.oid, 0, a.grantor, a.grantee, a.privilege_type, a.is_grantable, NULL, NULL "
                + "FROM pg_catalog.pg_class k JOIN pg_catalog.pg_namespace n ON n.oid = k.relnamespace "
                + "CROSS JOIN LATERAL pg_catalog.aclexplode(k.relacl) a WHERE n.nspname = ? AND k.relkind IN ('r', 'v', 'm', 'S', 'p', 'f') "
                + "ORDER BY k.oid, a.grantee, a.grantor, a.privilege_type LIMIT ?", args, "relation", db, dbOid, roles);
        acl(c, plan, p, "SELECT k.oid, t.attnum, a.grantor, a.grantee, a.privilege_type, a.is_grantable, t.attname::text, NULL "
                + "FROM pg_catalog.pg_attribute t JOIN pg_catalog.pg_class k ON k.oid = t.attrelid "
                + "JOIN pg_catalog.pg_namespace n ON n.oid = k.relnamespace CROSS JOIN LATERAL pg_catalog.aclexplode(t.attacl) a "
                + "WHERE n.nspname = ? AND k.relkind IN ('r', 'v', 'm', 'p', 'f') AND t.attnum > 0 AND NOT t.attisdropped "
                + "ORDER BY k.oid, t.attnum, a.grantee, a.grantor, a.privilege_type LIMIT ?", args, "column", db, dbOid, roles);
        query(c, "SELECT o.oid, o.polname, o.polrelid, o.polcmd::text, o.polpermissive, "
                + "pg_catalog.array_to_string(o.polroles, ','), o.polqual IS NOT NULL, o.polwithcheck IS NOT NULL "
                + "FROM pg_catalog.pg_policy o JOIN pg_catalog.pg_class k ON k.oid = o.polrelid "
                + "JOIN pg_catalog.pg_namespace n ON n.oid = k.relnamespace WHERE n.nspname = ? ORDER BY o.oid LIMIT ?",
                args, plan, p, POLICY, r -> {
                    long oid = r.getLong(1);
                    long relation = r.getLong(3);
                    SourceObjectRef policy = ref(POLICY, dbOid + "." + oid);
                    SourceLocator at = at(db, "pg_policy", oid);
                    // The server keeps a role as often as the policy names it; the relationship is one.
                    Set<Long> targets = new LinkedHashSet<>();
                    boolean publicRole = false;
                    for (String role : r.getString(6).split(",")) {
                        long id = Long.parseLong(role.strip());
                        if (id == 0) {
                            publicRole = true;
                        } else {
                            targets.add(id);
                        }
                    }
                    Map<String, String> f = new TreeMap<>();
                    f.put("database", db);
                    f.put("schema", schema);
                    Optional.ofNullable(relationNames.get(relation)).ifPresent(v -> f.put("relation", v));
                    f.put("name", r.getString(2));
                    f.put("command", policyCommand(r.getString(4)));
                    f.put("permissive", bool(r, 5));
                    f.put("applies_to_public", Boolean.toString(publicRole));
                    f.put("role_count", Integer.toString(targets.size()));
                    f.put("has_using", bool(r, 7));
                    f.put("has_with_check", bool(r, 8));
                    plan.object(p, policy, Facts.of(f), at, Set.of());
                    plan.relationship(p, POLICY_ON, policy, ref(RELATION, dbOid + "." + relation), at, Set.of());
                    for (long role : targets) {
                        plan.relationship(p, POLICY_ROLE, policy, ref(ROLE, Long.toString(role)), at, unresolved(roles, role));
                    }
                });
    }

    // --- ACLs --------------------------------------------------------------------------------

    /** One explicit ACL item: a grantee's privileges from one grantor on one object (or column). */
    private static final class AclItem {
        final long objectOid;
        final int column;
        final String columnName;
        final String defaultType;
        final long grantor;
        final long grantee;
        final TreeSet<String> privileges = new TreeSet<>();
        final TreeSet<String> grantable = new TreeSet<>();

        AclItem(long objectOid, int column, String columnName, String defaultType, long grantor, long grantee) {
            this.objectOid = objectOid;
            this.column = column;
            this.columnName = columnName;
            this.defaultType = defaultType;
            this.grantor = grantor;
            this.grantee = grantee;
        }
    }

    /**
     * Reads exploded ACL rows ({@code object oid, column, grantor, grantee, privilege, grantable,
     * column name, default object type}) and plans one {@code pg.acl-entry} per object, column,
     * grantee and grantor, linked to its object, grantee (none for PUBLIC) and grantor.
     */
    private void acl(Connection c, CoveragePlan plan, Partition p, String sql, List<Object> args, String kind, String db,
            Long dbOid, Set<Long> roles) throws SQLException {
        Map<String, AclItem> items = new LinkedHashMap<>();
        boolean complete = rows(c, sql, args, r -> {
            String key = r.getLong(1) + "/" + r.getInt(2) + "/" + r.getLong(4) + "/" + r.getLong(3);
            AclItem item = items.get(key);
            if (item == null) {
                item = new AclItem(r.getLong(1), r.getInt(2), r.getString(7), r.getString(8), r.getLong(3), r.getLong(4));
                items.put(key, item);
            }
            item.privileges.add(r.getString(5));
            if (r.getBoolean(6)) {
                item.grantable.add(r.getString(5));
            }
        });
        if (!complete) {
            plan.partial(p, ACL_ENTRY);
            plan.problem(Problem.general(ErrorClass.LIMIT_EXCEEDED, "postgresql.limit-reached"));
        }
        for (AclItem item : items.values()) {
            String objectKey = switch (kind) {
                case "database" -> "database:" + item.objectOid;
                case "column" -> "column:" + dbOid + "." + item.objectOid + "." + item.column;
                default -> kind + ":" + dbOid + "." + item.objectOid;
            };
            SourceObjectRef target = switch (kind) {
                case "database" -> ref(DATABASE, Long.toString(item.objectOid));
                case "schema" -> ref(SCHEMA, dbOid + "." + item.objectOid);
                case "default" -> ref(DEFAULT_ACL, dbOid + "." + item.objectOid);
                default -> ref(RELATION, dbOid + "." + item.objectOid);
            };
            String grantee = item.grantee == 0 ? "public" : Long.toString(item.grantee);
            SourceLocator at = new SourceLocator("postgresql:" + (db == null ? "cluster" : db) + "/acl/" + objectKey);
            Map<String, String> f = new TreeMap<>();
            f.put("object_kind", kind);
            if (db != null) {
                f.put("database", db);
            }
            f.put("privileges", String.join(",", item.privileges));
            if (!item.grantable.isEmpty()) {
                f.put("grantable", String.join(",", item.grantable));
            }
            f.put("grantee_public", Boolean.toString(item.grantee == 0));
            if (kind.equals("column")) {
                f.put("column", item.columnName);
                f.put("column_number", Integer.toString(item.column));
            }
            if (item.defaultType != null) {
                f.put("default_object_type", defaultObjectType(item.defaultType));
            }
            SourceObjectRef entry;
            Facts facts;
            try {
                entry = ref(ACL_ENTRY, objectKey + "/" + grantee + "/" + item.grantor);
                facts = Facts.of(f);
            } catch (InvalidObservationException e) {
                plan.reject(p, ACL_ENTRY, Problem.at(ErrorClass.INVALID_SOURCE_DATA, "postgresql.invalid-item", at));
                continue;
            }
            plan.object(p, entry, facts, at, Set.of());
            plan.relationship(p, ACL_ON, entry, target, at, Set.of());
            if (item.grantee != 0) {
                plan.relationship(p, ACL_GRANTEE, entry, ref(ROLE, Long.toString(item.grantee)), at, unresolved(roles, item.grantee));
            }
            plan.relationship(p, ACL_GRANTOR, entry, ref(ROLE, Long.toString(item.grantor)), at, unresolved(roles, item.grantor));
        }
    }

    // --- Query helpers ------------------------------------------------------------------------

    @FunctionalInterface
    private interface Row {
        void accept(ResultSet r) throws SQLException;
    }

    /**
     * Runs a bounded query ({@code LIMIT ?} last) and plans one item per row; a row whose values the
     * observation model refuses is rejected whole (the entry becomes partial). More rows than
     * {@code max-objects} make the entry partial.
     */
    private void query(Connection c, String sql, List<Object> args, CoveragePlan plan, Partition p, ObjectType type, Row row)
            throws SQLException {
        boolean complete = rows(c, sql, args, r -> {
            try {
                row.accept(r);
            } catch (IllegalArgumentException e) {
                plan.reject(p, type, Problem.at(ErrorClass.INVALID_SOURCE_DATA, "postgresql.invalid-item",
                        new SourceLocator("postgresql:" + p.value() + "/" + type.value())));
            }
        });
        if (!complete) {
            plan.partial(p, type);
            plan.problem(Problem.general(ErrorClass.LIMIT_EXCEEDED, "postgresql.limit-reached"));
        }
    }

    /** Runs a query with {@code args} and then the row limit; false if the limit was exceeded. */
    private boolean rows(Connection c, String sql, List<Object> args, Row row) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(sql)) {
            int i = 1;
            for (Object arg : args) {
                s.setObject(i++, arg);
            }
            s.setInt(i, maxObjects + 1);
            s.setFetchSize(500);
            int seen = 0;
            try (ResultSet r = s.executeQuery()) {
                while (r.next()) {
                    if (++seen > maxObjects) {
                        return false;
                    }
                    row.accept(r);
                }
            }
            return true;
        }
    }

    private SourceObjectRef ref(ObjectType type, String id) {
        return new SourceObjectRef(source, type, new NativeId(id));
    }

    private static SourceLocator at(String database, String catalog, long oid) {
        return new SourceLocator("postgresql:" + database + "/" + catalog + "/" + oid);
    }

    /** {@link Uncertainty#UNRESOLVED_REFERENCE} unless the role is among those that resolve. */
    private static Set<Uncertainty> unresolved(Set<Long> roles, long oid) {
        return roles != null && roles.contains(oid) ? Set.of() : Set.of(Uncertainty.UNRESOLVED_REFERENCE);
    }

    /** The role OIDs in this connection's snapshot (pg_roles is a shared catalog, readable by any role). */
    private static Set<Long> roleOids(Connection c) throws SQLException {
        Set<Long> oids = new HashSet<>();
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT r.oid FROM pg_catalog.pg_roles r")) {
            while (r.next()) {
                oids.add(r.getLong(1));
            }
        }
        return oids;
    }

    /**
     * The roles a database-local reference may resolve to: observed in this run's cluster partition
     * and present in the database's own snapshot. None if the cluster partition was not read.
     */
    static Set<Long> resolvable(Set<Long> observed, Set<Long> inSnapshot) {
        if (observed == null) {
            return Set.of();
        }
        Set<Long> both = new HashSet<>(observed);
        both.retainAll(inSnapshot);
        return both;
    }

    private static String bool(ResultSet r, int column) throws SQLException {
        return Boolean.toString(r.getBoolean(column));
    }

    static String relationKind(String relkind) {
        return switch (relkind) {
            case "r" -> "table";
            case "v" -> "view";
            case "m" -> "materialized-view";
            case "S" -> "sequence";
            case "p" -> "partitioned-table";
            case "f" -> "foreign-table";
            default -> "other";
        };
    }

    static String defaultObjectType(String code) {
        return switch (code) {
            case "r" -> "tables";
            case "S" -> "sequences";
            case "f" -> "functions";
            case "T" -> "types";
            case "n" -> "schemas";
            case "L" -> "large-objects";
            default -> "other";
        };
    }

    static String policyCommand(String code) {
        return switch (code) {
            case "r" -> "select";
            case "a" -> "insert";
            case "w" -> "update";
            case "d" -> "delete";
            case "*" -> "all";
            default -> "other";
        };
    }

    @Override
    public String toString() {
        return "PostgresqlConnector[" + source + ", databases " + databases + "]";
    }

    /** The configured databases, in canonical order (for tests). */
    List<String> databases() {
        return databases;
    }

}
