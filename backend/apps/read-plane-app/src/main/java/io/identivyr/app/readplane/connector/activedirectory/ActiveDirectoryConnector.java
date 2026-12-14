package io.identivyr.app.readplane.connector.activedirectory;

import io.identivyr.app.readplane.connector.CoveragePlan;
import io.identivyr.app.readplane.connector.activedirectory.Directory.DirectoryException;
import io.identivyr.app.readplane.connector.activedirectory.Directory.Entry;
import io.identivyr.connector.spi.CapabilityDeclaration;
import io.identivyr.connector.spi.Capability;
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
import java.time.Clock;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Read-only connector for the identities, groups and direct memberships of one Active Directory
 * domain, read from one domain controller over LDAPS (M1.3, ADR-040 §4; E-02a constraints).
 *
 * <ul>
 *   <li><b>Boundary.</b> One {@code subtree:<dn>} partition per configured base DN (canonical,
 *       lower-case, inside the domain's naming context, not overlapping). In each: users, computers,
 *       groups and organizational units, the direct memberships read from the groups' {@code member}
 *       attribute, and each account's primary group. The coverage reports the queried base DNs: the
 *       discovery identity may be able to read more than them (E-02a: no OU-scoped delegation).
 *   <li><b>Identity.</b> The native id is {@code objectGUID}: stable across renames and moves. The DN,
 *       {@code sAMAccountName} and every other attribute are versioned facts. The source identity is
 *       the domain's {@code objectSid}: another domain is another source instance, which the core
 *       refuses for this source. The run records the domain controller's {@code invocationId}.
 *   <li><b>Consistency: bracketed, never point-in-time.</b> Every run reads
 *       {@code highestCommittedUSN} and the DC's {@code invocationId} before and after the scan, on the
 *       same connection to the same DC. Unchanged, every entry is {@link ConsistencyClass#BRACKETED}
 *       (no committed change on that DC during the scan; not an atomic snapshot); changed, every entry
 *       is {@link ConsistencyClass#FUZZY} and its observations carry
 *       {@link Uncertainty#CONCURRENT_CHANGE_POSSIBLE}.
 *   <li><b>Memberships as stored.</b> Direct {@code member} values only, retrieved in ranges, never
 *       expanded or made transitive; the primary group is a separate relationship. A member outside the
 *       scanned subtrees is resolved by one bounded base read; a member that is not a user, computer or
 *       group (a contact, a foreign security principal) is not representable: the relationship is
 *       rejected and the entry PARTIAL, never silently dropped.
 *   <li><b>Minimal content.</b> No credential attribute is requested (password hashes, history,
 *       supplemental credentials, managed passwords, keys) and no free text (description, info,
 *       comments). No deleted object is read.
 *   <li><b>Least privilege, checked.</b> The connector refuses to run with an identity whose
 *       {@code tokenGroups} contain a privileged group (domain, enterprise or schema administrators,
 *       account, server, print or backup operators, ...), that is the domain's built-in administrator,
 *       or that is marked {@code adminCount}.
 *   <li><b>Unsupported, declared.</b> Incremental discovery (deferred: the read identity cannot see
 *       deletions, and a cursor must be bound to the DC's {@code invocationId} with a stale-cursor
 *       check in the core; ADR-040 §4), deletion events, transitive membership, point-in-time reads.
 * </ul>
 */
public final class ActiveDirectoryConnector implements Connector {

    public static final String TYPE = "active-directory";
    public static final String VERSION = "0.1.0";

    public static final ObjectType USER = new ObjectType("ad.user");
    public static final ObjectType COMPUTER = new ObjectType("ad.computer");
    public static final ObjectType GROUP = new ObjectType("ad.group");
    public static final ObjectType ORGANIZATIONAL_UNIT = new ObjectType("ad.organizational-unit");
    public static final RelationshipType MEMBER_OF = new RelationshipType("ad.member-of");
    public static final RelationshipType PRIMARY_GROUP = new RelationshipType("ad.primary-group");
    public static final List<ObservedType> SUBTREE_TYPES = List.of(USER, COMPUTER, GROUP, ORGANIZATIONAL_UNIT, MEMBER_OF,
            PRIMARY_GROUP);

    static final int MAX_SUBTREES = 16;
    static final int DEFAULT_MAX_OBJECTS = 50_000;
    static final int DEFAULT_PAGE_SIZE = 200;
    static final int DEFAULT_MEMBER_RANGE = 1000;
    static final int DEFAULT_MAX_LOOKUPS = 1000;
    private static final Pattern DOMAIN_SID = Pattern.compile("S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}");
    private static final Pattern RANGE = Pattern.compile("member;range=([0-9]+)-([0-9]+|\\*)");
    /** Relative ids of the domain's privileged accounts and groups. */
    static final Set<Long> PRIVILEGED_DOMAIN_RIDS = Set.of(500L, 502L, 512L, 516L, 517L, 518L, 519L, 520L, 521L, 526L, 527L);
    /** Builtin privileged groups: Administrators, Account, Server, Print and Backup Operators, Replicator. */
    static final Set<String> PRIVILEGED_BUILTIN_SIDS = Set.of("S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550",
            "S-1-5-32-551", "S-1-5-32-552");
    static final List<String> ENTRY_ATTRIBUTES = List.of("objectGUID", "objectSid", "objectClass", "distinguishedName",
            "sAMAccountName", "userPrincipalName", "userAccountControl", "employeeID", "employeeNumber", "primaryGroupID",
            "groupType", "dNSHostName", "servicePrincipalName", "adminCount", "ou");
    private static final int ACCOUNT_DISABLED = 0x2;

    private final SourceSystemKey source;
    private final List<String> bases;
    private final Optional<String> expectedDomain;
    private final String user;
    private final int maxObjects;
    private final int pageSize;
    private final int memberRange;
    private final int maxLookups;
    private final Clock clock;
    private final Directory.Factory directories;

    public ActiveDirectoryConnector(ConnectorConfiguration configuration, Clock clock, Directory.Factory directories)
            throws ConnectorException {
        this.source = configuration.source();
        this.clock = clock;
        this.directories = directories;
        this.user = configuration.requiredSetting("user").strip();
        TreeMap<String, Partition> canonical = new TreeMap<>();
        for (String dn : configuration.requiredSetting("base-dns").split(";", -1)) {
            String d = dn.strip();
            try {
                Partition p = Partition.subtree(d);
                if (!p.baseDn().equals(d) || canonical.put(d, p) != null) {
                    throw ConnectorException.configuration("setting.invalid-base-dns");
                }
            } catch (IllegalArgumentException e) {
                throw ConnectorException.configuration("setting.invalid-base-dns");
            }
        }
        if (canonical.isEmpty() || canonical.size() > MAX_SUBTREES) {
            throw ConnectorException.configuration("setting.invalid-base-dns");
        }
        for (Partition a : canonical.values()) {
            for (Partition b : canonical.values()) {
                if (a != b && a.containsSubtree(b)) {
                    throw ConnectorException.configuration("setting.invalid-base-dns");
                }
            }
        }
        this.bases = List.copyOf(canonical.keySet());
        this.expectedDomain = configuration.setting("domain-sid").map(String::strip);
        if (expectedDomain.isPresent() && !DOMAIN_SID.matcher(expectedDomain.get()).matches()) {
            throw ConnectorException.configuration("setting.invalid-domain-sid");
        }
        this.maxObjects = intSetting(configuration, "max-objects", DEFAULT_MAX_OBJECTS, 1, 1_000_000);
        this.pageSize = intSetting(configuration, "page-size", DEFAULT_PAGE_SIZE, 1, 1000);
        this.memberRange = intSetting(configuration, "member-range", DEFAULT_MEMBER_RANGE, 2, 1500);
        this.maxLookups = intSetting(configuration, "max-lookups", DEFAULT_MAX_LOOKUPS, 0, 100_000);
    }

    private static int intSetting(ConnectorConfiguration c, String name, int fallback, int min, int max) throws ConnectorException {
        try {
            int v = Integer.parseInt(c.setting(name).orElse(Integer.toString(fallback)).strip());
            if (v < min || v > max) {
                throw ConnectorException.configuration("setting.invalid-" + name);
            }
            return v;
        } catch (NumberFormatException e) {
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
                "reads users, computers, groups, organizational units and direct memberships of the configured subtrees"));
        m.put(Capability.PAGINATION, Support.supported("paged results; group members in ranges"));
        m.put(Capability.INCREMENTAL_DISCOVERY, Support.unsupported(
                "deferred: deletions are invisible to the read identity and cursors need a DC-bound stale check in the core"));
        m.put(Capability.DELETION_DETECTION, Support.unsupported(
                "deleted objects are not readable by the read identity; absence from a complete bracketed run is reported through coverage"));
        m.put(Capability.CHANGE_BRACKETING, Support.supported(
                "highestCommittedUSN and invocationId of the same DC, before and after the scan"));
        m.put(Capability.POINT_IN_TIME_READ, Support.unsupported("a directory scan is never atomic"));
        m.put(Capability.TRANSITIVE_MEMBERSHIP, Support.unsupported("direct memberships only, never expanded"));
        return new CapabilityDeclaration(m);
    }

    @Override
    public CoverageBoundary boundary() {
        List<CoverageBoundary.PartitionScope> scopes = new ArrayList<>();
        for (String base : bases) {
            scopes.add(new CoverageBoundary.PartitionScope(Partition.subtree(base), SUBTREE_TYPES));
        }
        return new CoverageBoundary(source, scopes, List.of());
    }

    @Override
    public Map<ObjectType, Set<String>> attributes() {
        Map<ObjectType, Set<String>> m = new LinkedHashMap<>();
        m.put(USER, Set.of("distinguished_name", "sam_account_name", "user_principal_name", "object_sid", "user_account_control",
                "account_disabled", "employee_id", "employee_number", "primary_group_id", "has_service_principal_name",
                "admin_count"));
        m.put(COMPUTER, Set.of("distinguished_name", "sam_account_name", "dns_host_name", "object_sid", "user_account_control",
                "account_disabled", "primary_group_id", "admin_count", "managed_service_account"));
        m.put(GROUP, Set.of("distinguished_name", "sam_account_name", "object_sid", "group_type", "group_scope",
                "security_enabled", "system_created", "admin_count"));
        m.put(ORGANIZATIONAL_UNIT, Set.of("distinguished_name", "name"));
        return m;
    }

    @Override
    public HealthReport health() {
        try (Directory d = directories.open()) {
            d.read("", List.of("highestCommittedUSN"));
            return HealthReport.up(clock.instant());
        } catch (DirectoryException e) {
            return HealthReport.of(e.errorClass() == ErrorClass.AUTHORIZATION ? HealthStatus.DEGRADED : HealthStatus.DOWN,
                    e.errorClass(), clock.instant());
        }
    }

    // --- Discovery ------------------------------------------------------------------------------

    /** What the DC reports about itself and the domain: the bracket and the source identity. */
    record Marker(long usn, String invocationId) {
    }

    /** One scanned object, for resolving members and primary groups. */
    private record Scanned(SourceObjectRef ref, Partition partition, Optional<String> sid) {
    }

    @Override
    public DiscoveryResult discoverFull(DiscoveryRequest request, ObservationSink sink) throws ConnectorException {
        CoveragePlan plan = new CoveragePlan(clock, ConsistencyClass.BRACKETED);
        try (Directory d = directories.open()) {
            Entry root = d.read("", List.of("highestCommittedUSN", "dsServiceName", "defaultNamingContext"))
                    .orElseThrow(() -> new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.no-root-dse"));
            String namingContext = root.text("defaultNamingContext")
                    .orElseThrow(() -> new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.no-root-dse"));
            String dsService = root.text("dsServiceName")
                    .orElseThrow(() -> new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.no-root-dse"));
            Marker before = marker(d, dsService);
            String domainSid = AdValues.sid(d.read(namingContext, List.of("objectSid")).flatMap(e -> e.binary("objectSid"))
                    .orElseThrow(() -> new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.no-domain-sid")));
            if (expectedDomain.isPresent() && !expectedDomain.get().equals(domainSid)) {
                throw new ConnectorException(ErrorClass.CONFIGURATION, "active-directory.domain-mismatch");
            }
            String context = namingContext.toLowerCase(Locale.ROOT).replace(", ", ",");
            for (String base : bases) {
                if (!base.equals(context) && !base.endsWith("," + context)) {
                    throw new ConnectorException(ErrorClass.CONFIGURATION, "active-directory.base-outside-domain");
                }
            }
            checkIdentity(d, namingContext, domainSid);

            Map<String, Scanned> byDn = new HashMap<>();
            Map<String, Scanned> bySid = new HashMap<>();
            Map<Partition, List<Entry>> groups = new LinkedHashMap<>();
            Map<Partition, List<Entry>> accounts = new LinkedHashMap<>();
            int[] count = {0};
            for (String base : bases) {
                Partition p = Partition.subtree(base);
                plan.touch(p, SUBTREE_TYPES);
                List<Entry> groupEntries = new ArrayList<>();
                List<Entry> accountEntries = new ArrayList<>();
                try {
                    List<String> attributes = new ArrayList<>(ENTRY_ATTRIBUTES);
                    attributes.add("member;range=0-" + (memberRange - 1));
                    d.search(base, "(|(objectClass=user)(objectClass=group)(objectClass=organizationalUnit))", attributes, pageSize,
                            e -> {
                                if (++count[0] > maxObjects) {
                                    throw new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.limit-reached");
                                }
                                Optional<Scanned> s = object(plan, p, e, domainSid);
                                if (s.isEmpty()) {
                                    return;
                                }
                                byDn.put(normalize(e.dn()), s.get());
                                s.get().sid().ifPresent(sid -> bySid.put(sid, s.get()));
                                if (s.get().ref().type().equals(GROUP)) {
                                    groupEntries.add(e);
                                } else if (!s.get().ref().type().equals(ORGANIZATIONAL_UNIT)) {
                                    accountEntries.add(e);
                                }
                            });
                } catch (DirectoryException e) {
                    plan.problem(Problem.at(e.errorClass(), e.code(), new SourceLocator("ldap:" + p.value())));
                    if (e.code().equals("active-directory.limit-reached")) {
                        SUBTREE_TYPES.forEach(t -> plan.partial(p, t));
                    } else {
                        plan.fail(p, SUBTREE_TYPES);
                        if (e.errorClass() == ErrorClass.UNAVAILABLE || e.errorClass() == ErrorClass.AUTHENTICATION) {
                            throw e;
                        }
                    }
                }
                groups.put(p, groupEntries);
                accounts.put(p, accountEntries);
            }

            Lookups lookups = new Lookups(d, byDn, bySid, maxLookups);
            for (var g : groups.entrySet()) {
                for (Entry e : g.getValue()) {
                    members(d, plan, g.getKey(), e, lookups);
                }
            }
            for (var a : accounts.entrySet()) {
                for (Entry e : a.getValue()) {
                    primaryGroup(plan, a.getKey(), e, domainSid, lookups);
                }
            }

            Marker after = marker(d, dsService);
            if (after.usn() != before.usn() || !after.invocationId().equals(before.invocationId())) {
                // A committed change on this DC during the scan (or another DC database): nothing read can
                // claim more than a fuzzy view, and no absence may be concluded from it.
                plan.weakenAll(ConsistencyClass.FUZZY);
            }
            plan.emit(request.deadline(), sink);
            String version = "invocation=" + before.invocationId() + ";usn=" + before.usn() + "-" + after.usn();
            return new DiscoveryResult(plan.coverage(boundary()), plan.problems("active-directory.more-problems"), Optional.empty(),
                    Optional.of(version), Optional.of(domainSid));
        } catch (DirectoryException e) {
            throw new ConnectorException(e.errorClass(), e.code());
        }
    }

    private static Marker marker(Directory d, String dsService) throws DirectoryException {
        Entry root = d.read("", List.of("highestCommittedUSN"))
                .orElseThrow(() -> new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.no-root-dse"));
        long usn;
        try {
            usn = Long.parseLong(root.text("highestCommittedUSN").orElse(""));
        } catch (NumberFormatException e) {
            throw new DirectoryException(ErrorClass.INVALID_SOURCE_DATA, "active-directory.no-usn");
        }
        byte[] invocation = d.read(dsService, List.of("invocationId")).flatMap(e -> e.binary("invocationId"))
                .orElseThrow(() -> new DirectoryException(ErrorClass.AUTHORIZATION, "active-directory.no-invocation-id"));
        return new Marker(usn, AdValues.guid(invocation));
    }

    /**
     * The discovery identity itself, read before anything else: refused if it is the built-in
     * administrator, is marked {@code adminCount}, or holds a privileged group in its token.
     */
    private void checkIdentity(Directory d, String namingContext, String domainSid) throws DirectoryException, ConnectorException {
        List<Entry> self = new ArrayList<>();
        d.searchDomain(namingContext, "(&(objectClass=user)(userPrincipalName=" + AdValues.escapeFilter(user) + "))",
                List.of("objectSid", "adminCount"), self::add);
        if (self.size() != 1) {
            throw new ConnectorException(ErrorClass.CONFIGURATION, "active-directory.identity-not-found");
        }
        Entry me = self.get(0);
        Entry token = d.read(me.dn(), List.of("tokenGroups"))
                .orElseThrow(() -> new DirectoryException(ErrorClass.AUTHORIZATION, "active-directory.no-token-groups"));
        List<String> sids = new ArrayList<>();
        me.binary("objectSid").map(AdValues::sid).ifPresent(sids::add);
        for (Object v : token.values("tokenGroups")) {
            if (v instanceof byte[] b) {
                sids.add(AdValues.sid(b));
            }
        }
        if (token.values("tokenGroups").isEmpty()) {
            throw new DirectoryException(ErrorClass.AUTHORIZATION, "active-directory.no-token-groups");
        }
        boolean privileged = me.text("adminCount").map(v -> !v.equals("0")).orElse(false);
        for (String sid : sids) {
            if (PRIVILEGED_BUILTIN_SIDS.contains(sid)) {
                privileged = true;
            }
            if (sid.startsWith(domainSid + "-")) {
                long rid = Long.parseLong(sid.substring(domainSid.length() + 1));
                privileged |= PRIVILEGED_DOMAIN_RIDS.contains(rid);
            }
        }
        if (privileged) {
            throw new ConnectorException(ErrorClass.CONFIGURATION, "active-directory.over-privileged-identity");
        }
    }

    /** Plans one scanned entry as an object; empty for an object class this connector does not observe. */
    private Optional<Scanned> object(CoveragePlan plan, Partition p, Entry e, String domainSid) {
        List<String> classes = e.values("objectClass").stream().map(o -> o.toString().toLowerCase(Locale.ROOT)).toList();
        ObjectType type;
        if (classes.contains("computer")) {
            type = COMPUTER;
        } else if (classes.contains("user") && !classes.contains("foreignsecurityprincipal")) {
            type = USER;
        } else if (classes.contains("group")) {
            type = GROUP;
        } else if (classes.contains("organizationalunit")) {
            type = ORGANIZATIONAL_UNIT;
        } else {
            return Optional.empty();
        }
        Optional<byte[]> guid = e.binary("objectGUID");
        if (guid.isEmpty() || guid.get().length != 16) {
            plan.reject(p, type, Problem.at(ErrorClass.INVALID_SOURCE_DATA, "active-directory.no-object-guid",
                    new SourceLocator("ldap:" + p.value())));
            return Optional.empty();
        }
        String id = AdValues.guid(guid.get());
        Optional<String> sid = e.binary("objectSid").map(AdValues::sid);
        Map<String, String> f = new LinkedHashMap<>();
        f.put("distinguished_name", e.dn());
        e.text("sAMAccountName").ifPresent(v -> f.put("sam_account_name", v));
        sid.ifPresent(v -> f.put("object_sid", v));
        e.text("adminCount").ifPresent(v -> f.put("admin_count", v));
        if (type.equals(USER) || type.equals(COMPUTER)) {
            Optional<Long> uac = e.text("userAccountControl").flatMap(AdValues::number);
            uac.ifPresent(v -> {
                f.put("user_account_control", Long.toString(v));
                f.put("account_disabled", Boolean.toString((v & ACCOUNT_DISABLED) != 0));
            });
            e.text("primaryGroupID").ifPresent(v -> f.put("primary_group_id", v));
        }
        if (type.equals(USER)) {
            e.text("userPrincipalName").ifPresent(v -> f.put("user_principal_name", v));
            e.text("employeeID").ifPresent(v -> f.put("employee_id", v));
            e.text("employeeNumber").ifPresent(v -> f.put("employee_number", v));
            f.put("has_service_principal_name", Boolean.toString(!e.values("servicePrincipalName").isEmpty()));
        } else if (type.equals(COMPUTER)) {
            e.text("dNSHostName").ifPresent(v -> f.put("dns_host_name", v));
            f.put("managed_service_account", Boolean.toString(classes.contains("msds-groupmanagedserviceaccount")
                    || classes.contains("msds-managedserviceaccount")));
        } else if (type.equals(GROUP)) {
            Optional<Long> groupType = e.text("groupType").flatMap(AdValues::number);
            groupType.ifPresent(v -> {
                f.put("group_type", Long.toString(v));
                f.put("group_scope", AdValues.groupScope(v));
                f.put("security_enabled", Boolean.toString((v & 0x80000000L) != 0));
                f.put("system_created", Boolean.toString((v & 0x1L) != 0));
            });
        } else {
            e.text("ou").ifPresent(v -> f.put("name", v));
        }
        SourceObjectRef ref = new SourceObjectRef(source, type, new NativeId(id));
        try {
            plan.object(p, ref, Facts.of(f), locator(id), Set.of());
        } catch (IllegalArgumentException invalid) {
            // A value beyond the fact limits: the record is rejected whole, never truncated.
            plan.reject(p, type, Problem.at(ErrorClass.INVALID_SOURCE_DATA, "active-directory.invalid-record", locator(id)));
            return Optional.empty();
        }
        return Optional.of(new Scanned(ref, p, sid));
    }

    /** Resolves DNs and SIDs that were not scanned with one bounded base read each. */
    private static final class Lookups {
        private final Directory directory;
        private final Map<String, Scanned> byDn;
        private final Map<String, Scanned> bySid;
        private final Map<String, Optional<SourceObjectRef>> resolved = new HashMap<>();
        private int remaining;

        Lookups(Directory directory, Map<String, Scanned> byDn, Map<String, Scanned> bySid, int max) {
            this.directory = directory;
            this.byDn = byDn;
            this.bySid = bySid;
            this.remaining = max;
        }

        /** The object a DN names; empty if it is not a user, computer or group, or the lookup budget is spent. */
        Optional<SourceObjectRef> dn(String dn, SourceSystemKey source) throws DirectoryException {
            Scanned s = byDn.get(normalize(dn));
            if (s != null) {
                return Optional.of(s.ref());
            }
            return lookup(dn, source);
        }

        Optional<SourceObjectRef> sid(String sid, SourceSystemKey source) throws DirectoryException {
            Scanned s = bySid.get(sid);
            if (s != null) {
                return Optional.of(s.ref());
            }
            return lookup("<SID=" + sid + ">", source);
        }

        boolean exhausted() {
            return remaining <= 0;
        }

        private Optional<SourceObjectRef> lookup(String name, SourceSystemKey source) throws DirectoryException {
            String key = normalize(name);
            if (resolved.containsKey(key)) {
                return resolved.get(key);
            }
            if (remaining <= 0) {
                return Optional.empty();
            }
            remaining--;
            Optional<SourceObjectRef> ref = directory.read(name, List.of("objectGUID", "objectClass")).flatMap(e -> {
                List<String> classes = e.values("objectClass").stream().map(o -> o.toString().toLowerCase(Locale.ROOT)).toList();
                ObjectType type = classes.contains("computer") ? COMPUTER
                        : classes.contains("group") ? GROUP
                        : classes.contains("user") && !classes.contains("foreignsecurityprincipal") ? USER : null;
                Optional<byte[]> guid = e.binary("objectGUID");
                return type == null || guid.isEmpty() || guid.get().length != 16 ? Optional.empty()
                        : Optional.of(new SourceObjectRef(source, type, new NativeId(AdValues.guid(guid.get()))));
            });
            resolved.put(key, ref);
            return ref;
        }
    }

    /** The direct members of one group, every range of its {@code member} attribute. */
    private void members(Directory d, CoveragePlan plan, Partition p, Entry group, Lookups lookups) throws DirectoryException {
        SourceObjectRef to = new SourceObjectRef(source, GROUP, new NativeId(AdValues.guid(group.binary("objectGUID").orElseThrow())));
        List<String> values = new ArrayList<>();
        Entry current = group;
        int guard = 0;
        while (true) {
            String rangeKey = null;
            for (String key : current.attributes().keySet()) {
                if (key.equals("member") || key.startsWith("member;range=")) {
                    rangeKey = key;
                }
            }
            if (rangeKey == null) {
                break;
            }
            current.values(rangeKey).forEach(v -> values.add(v.toString()));
            if (rangeKey.equals("member")) {
                break;
            }
            Matcher m = RANGE.matcher(rangeKey);
            if (!m.matches()) {
                plan.reject(p, MEMBER_OF, Problem.at(ErrorClass.INVALID_SOURCE_DATA, "active-directory.invalid-range", locator(to.nativeId().value())));
                return;
            }
            if (m.group(2).equals("*")) {
                break;
            }
            long next = Long.parseLong(m.group(2)) + 1;
            if (++guard > 100_000) {
                plan.reject(p, MEMBER_OF, Problem.at(ErrorClass.INVALID_SOURCE_DATA, "active-directory.invalid-range", locator(to.nativeId().value())));
                return;
            }
            Optional<Entry> more = d.read(group.dn(), List.of("member;range=" + next + "-" + (next + memberRange - 1)));
            if (more.isEmpty()) {
                // The group disappeared between pages: its members cannot be complete.
                plan.reject(p, MEMBER_OF, Problem.at(ErrorClass.INVALID_SOURCE_DATA, "active-directory.group-vanished", locator(to.nativeId().value())));
                return;
            }
            current = more.get();
        }
        for (String member : values) {
            Optional<SourceObjectRef> from = lookups.dn(member, source);
            if (from.isEmpty()) {
                plan.reject(p, MEMBER_OF, Problem.at(ErrorClass.INVALID_SOURCE_DATA,
                        lookups.exhausted() ? "active-directory.lookup-limit" : "active-directory.unsupported-member",
                        locator(to.nativeId().value())));
                continue;
            }
            plan.relationship(p, MEMBER_OF, from.get(), to, locator(to.nativeId().value()), Set.of());
        }
    }

    /** The primary group of one account: the group whose SID is the domain SID and the account's primaryGroupID. */
    private void primaryGroup(CoveragePlan plan, Partition p, Entry account, String domainSid, Lookups lookups) throws DirectoryException {
        Optional<Long> rid = account.text("primaryGroupID").flatMap(AdValues::number);
        Optional<byte[]> guid = account.binary("objectGUID");
        if (rid.isEmpty() || guid.isEmpty()) {
            return;
        }
        List<String> classes = account.values("objectClass").stream().map(o -> o.toString().toLowerCase(Locale.ROOT)).toList();
        SourceObjectRef from = new SourceObjectRef(source, classes.contains("computer") ? COMPUTER : USER,
                new NativeId(AdValues.guid(guid.get())));
        Optional<SourceObjectRef> group = lookups.sid(domainSid + "-" + rid.get(), source);
        if (group.isEmpty()) {
            plan.reject(p, PRIMARY_GROUP, Problem.at(ErrorClass.INVALID_SOURCE_DATA,
                    lookups.exhausted() ? "active-directory.lookup-limit" : "active-directory.primary-group-unresolved",
                    locator(from.nativeId().value())));
            return;
        }
        plan.relationship(p, PRIMARY_GROUP, from, group.get(), locator(from.nativeId().value()), Set.of());
    }

    static String normalize(String dn) {
        return dn.toLowerCase(Locale.ROOT).replace(", ", ",");
    }

    private static SourceLocator locator(String guid) {
        return new SourceLocator("ldap:objectGUID=" + guid);
    }
}
