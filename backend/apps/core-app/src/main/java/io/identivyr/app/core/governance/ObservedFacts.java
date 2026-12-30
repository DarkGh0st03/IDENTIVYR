package io.identivyr.app.core.governance;

import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.app.core.access.SourceLoader;
import io.identivyr.app.core.access.SourceLoader.Fitted;
import io.identivyr.app.core.access.SourceLoader.LeftOut;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.access.directory.CredentialsDirectory;
import io.identivyr.access.kubernetes.CredentialsKubernetes;
import io.identivyr.access.postgresql.CredentialsPostgresql;
import io.identivyr.access.postgresql.PostgresqlFacts;
import io.identivyr.governance.CredentialFacts;
import io.identivyr.governance.CredentialFacts.Changed;
import io.identivyr.governance.CredentialFacts.Existence;
import io.identivyr.governance.CredentialFacts.Expiry;
import io.identivyr.governance.CredentialFacts.Kind;
import io.identivyr.governance.CredentialFacts.Persistence;
import io.identivyr.governance.DatabaseFacts;
import java.time.Instant;
import io.identivyr.governance.DatabaseFacts.NamedObject;
import io.identivyr.governance.DatabaseFacts.ObjectKind;
import io.identivyr.governance.DatabaseFacts.ObjectName;
import io.identivyr.governance.DatabaseFacts.PrivilegeGrant;
import io.identivyr.governance.DatabaseFacts.Privileges;
import io.identivyr.governance.DatabaseFacts.Reference;
import io.identivyr.governance.DatabaseFacts.RoleMembership;
import io.identivyr.governance.DatabaseFacts.RoleOptions;
import io.identivyr.governance.Declarations;
import io.identivyr.governance.Facts;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Association;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Lead;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.LoginRole;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Facts.SubjectLink;
import io.identivyr.governance.MidpointFacts;
import io.identivyr.governance.Observed;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import io.identivyr.identity.IdentityReason;
import io.identivyr.identity.PrincipalRef;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.identity.Vocabulary.CorrelationOutcome;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.CoverageEntryState;
import io.identivyr.observation.projection.Projection.Finding;
import io.identivyr.observation.projection.Projection.FreshnessState;
import io.identivyr.observation.projection.Projection.ItemEvidence;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.RelationshipState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Translates one projection session and the correlation made on it into the facts of the governance rules (ADR-051 §1,
 * M3-B). It decides nothing about violations. Where a value a rule needs was not observed, or does not say what it
 * should, the object keeps its place and stops being current: it can then be counted, never judged.
 */
final class ObservedFacts {

    static final String HAS_SUBJECT = "k8s.has-subject";
    static final String BINDING_SUBJECT = "k8s.binding-subject";
    private static final String ACL_ENTRY = "pg.acl-entry";
    /** Rows that no declaration can approve: about one column, and about objects not made yet. */
    private static final Set<String> NOT_JUDGED = Set.of("column", "default");
    /** A partition no object can have: such an entry supports no absence. */
    private static final String NO_PARTITION = "(no partition)";

    private final Loaded loaded;
    private final Map<PrincipalRef, PrincipalResult> principals = new HashMap<>();
    private final List<Person> people = new ArrayList<>();
    private final List<Account> accounts = new ArrayList<>();
    private final List<NonHuman> nonHumans = new ArrayList<>();
    private final List<LoginRole> loginRoles = new ArrayList<>();
    private final List<Binding> bindings = new ArrayList<>();
    private final List<Group> groups = new ArrayList<>();
    private final List<NamedObject> databaseObjects = new ArrayList<>();
    private final List<RoleMembership> databaseMemberships = new ArrayList<>();
    private final List<PrivilegeGrant> databaseGrants = new ArrayList<>();
    private final List<MidpointFacts.Person> midpointPeople = new ArrayList<>();
    private final List<MidpointFacts.Role> midpointRoles = new ArrayList<>();
    private final List<MidpointFacts.DirectoryObject> midpointAccounts = new ArrayList<>();
    private final List<MidpointFacts.DirectoryObject> midpointGroups = new ArrayList<>();
    /** What only the directory's own evaluator can judge. */
    private static final Set<String> MEMBERSHIPS = Set.of("ad.member-of", "ad.primary-group");

    private final List<Coverage> coverage = new ArrayList<>();
    private final List<CredentialFacts.Credential> credentialRecords = new ArrayList<>();
    private final List<CredentialFacts.Unobserved> credentialGaps = new ArrayList<>();

    private final Map<String, LeftOut> leftOut;
    private final Map<String, String> uncorrelated;

    private ObservedFacts(Fitted sources, Collection<PrincipalResult> correlated, Map<String, String> uncorrelated) {
        this.loaded = sources.loaded();
        this.leftOut = sources.leftOut();
        this.uncorrelated = uncorrelated;
        correlated.forEach(p -> principals.put(p.ref(), p));
    }

    /**
     * @param loaded every declared source, whole; of a PostgreSQL server that is not listed in full at least its roles
     * @param correlation made in the same session
     */
    static Facts of(Declarations declared, Loaded loaded, CorrelationResult correlation) {
        return of(declared, new Fitted(loaded, Map.of()), correlation.principals(), Map.of());
    }

    /**
     * @param sources the declared sources, each of them loaded or left out
     * @param correlated the principals of the loaded directories
     * @param uncorrelated the loaded directories whose accounts were not correlated, each with the limit that was exceeded
     */
    static Facts of(Declarations declared, Fitted sources, Collection<PrincipalResult> correlated, Map<String, String> uncorrelated) {
        return new ObservedFacts(sources, correlated, uncorrelated).facts(declared);
    }

    /** The code of a limit, as reasons and refusals say it. */
    static String limit(SourceLoader.Refusal reason) {
        return code(reason);
    }

    /** With the name of the setting: the PostgreSQL servers that are listed in full have a bound of their own, and so have the midPoints. */
    static String limit(Declarations declared, String source, SourceLoader.Refusal reason) {
        String own = declared.desiredDatabaseServers().contains(source) ? "database-servers-" : declared.midpoints().contains(source) ? "midpoints-" : "";
        return own + limit(reason);
    }

    private Facts facts(Declarations declared) {
        loaded(declared.people()).ifPresent(this::people);
        declared.directories().forEach(d -> loaded(d).ifPresent(this::directory));
        declared.clusters().forEach(c -> loaded(c).ifPresent(s -> cluster(s, declared.desiredClusters().contains(c))));
        declared.databaseServers().forEach(d -> loaded(d).ifPresent(s -> databaseServer(s, declared.desiredDatabaseServers().contains(d))));
        // Not loaded for a report that doesn't need them.
        declared.midpoints().stream().filter(loaded.sources()::containsKey).forEach(m -> midpoint(loaded.sources().get(m)));
        credentials(declared);
        loaded.sources().values().forEach(s -> coverage(s.state(), s.coverage(), Set.of()));
        // Its entries stay, and none of them supports anything: an empty source with a clean reading would say that nothing is there.
        leftOut.forEach((source, s) -> coverage(s.state(), s.coverage(),
                Set.of(new Reason("source-over-bound", limit(declared, source, s.limit())))));
        // The epochs of every source, also undeclared: the correlation read them all.
        return new Facts(loaded.context().evaluatedAt(), loaded.context().configurationDigest(), loaded.context().epochs(),
                people, accounts, nonHumans, loginRoles, bindings, groups,
                new DatabaseFacts(databaseObjects, databaseMemberships, databaseGrants),
                new MidpointFacts(midpointPeople, midpointRoles, midpointAccounts, midpointGroups),
                new CredentialFacts(credentialRecords, credentialGaps), coverage);
    }

    private Optional<SourceFacts> loaded(String source) {
        SourceFacts facts = loaded.sources().get(source);
        if (facts == null && !leftOut.containsKey(source)) {
            throw new IllegalStateException("a declared source was neither loaded nor left out");
        }
        return Optional.ofNullable(facts);
    }

    /**
     * The credential metadata of the sources a policy names (G10). Reuses the credentials-report readers for the tokens and
     * takes each reading's standing and start from the source object, so a missing date never makes the account not current
     * for the other rules. Only sources a policy names, so it costs nothing where G10 is off.
     */
    private void credentials(Declarations declared) {
        Instant asOf = loaded.context().evaluatedAt();
        Set<String> sources = declared.credentialPolicies().stream()
                .map(Declarations.CredentialPolicyKey::source).collect(java.util.stream.Collectors.toCollection(java.util.LinkedHashSet::new));
        for (String source : sources) {
            SourceFacts sf = loaded.sources().get(source);
            if (sf == null) {
                continue; // not read; G05 counts the gap from the coverage
            }
            // An OID is unique only within its catalogue: key an object by type and native id, never the id alone.
            Map<String, ObjectState> byId = new HashMap<>();
            sf.objects().forEach(o -> byId.put(key(o.type(), o.nativeId()), o));
            Set<String> covered = declared.credentialPolicies().stream()
                    .filter(k -> k.source().equals(source)).map(Declarations.CredentialPolicyKey::type)
                    .collect(java.util.stream.Collectors.toSet());
            Set<String> emitted = new HashSet<>();
            if (declared.directories().contains(source)) {
                directoryCredentials(sf, asOf, byId, emitted);
            } else if (declared.clusters().contains(source)) {
                kubernetesCredentials(sf, byId, emitted);
            } else if (declared.databaseServers().contains(source)) {
                postgresqlCredentials(sf, asOf, byId, emitted);
            }
            // Objects a complete reading no longer finds (the readers drop them): judged through the present gate, so
            // their findings close as absent instead of staying open for ever (one credential per covered type).
            absentSweep(sf, covered, emitted);
        }
    }

    private static String key(String type, String nativeId) {
        return type + "\u0000" + nativeId;
    }

    private void directoryCredentials(SourceFacts sf, Instant asOf, Map<String, ObjectState> byId, Set<String> emitted) {
        CredentialsDirectory.Report report = new CredentialsDirectory().of(sf.state(), sf.objects(), asOf);
        for (CredentialsDirectory.Credential c : report.credentials()) {
            ObjectState o = byId.get(key(c.subject().type(), c.subject().nativeId()));
            if (o == null || !emitted.add(key(c.subject().type(), c.subject().nativeId()))) {
                continue;
            }
            Persistence persistent = CredentialTranslation.persistence(c.persistent());
            credentialRecords.add(new CredentialFacts.Credential(c.subject(), Kind.PASSWORD,
                    CredentialTranslation.expiry(c.passwordExpiry()), CredentialTranslation.expiry(c.accountExpiry()),
                    CredentialTranslation.changed(c.changedAt()), persistent, CredentialTranslation.existence(c.existence()),
                    enabled(c.accountDisabled() == null ? null : !c.accountDisabled()), c.smartCardRequired(),
                    persistent == Persistence.ROTATION_DELEGATED, observed(o)));
        }
        report.missing().forEach(m -> gap(sf.state().source(), m.subject(), m.reason()));
    }

    private void postgresqlCredentials(SourceFacts sf, Instant asOf, Map<String, ObjectState> byId, Set<String> emitted) {
        PostgresqlFacts facts = new PostgresqlFacts(sf.state(), sf.objects(), sf.relationships(), sf.coverage());
        CredentialsPostgresql.Report report = new CredentialsPostgresql().of(facts, asOf);
        for (CredentialsPostgresql.Credential c : report.credentials()) {
            ObjectState o = byId.get(key(c.subject().type(), c.subject().nativeId()));
            if (o == null || !emitted.add(key(c.subject().type(), c.subject().nativeId()))) {
                continue;
            }
            credentialRecords.add(new CredentialFacts.Credential(c.subject(), Kind.PASSWORD,
                    CredentialTranslation.expiry(c.passwordExpiry()), Expiry.NOT_OBSERVED, Changed.NOT_OBSERVED,
                    Persistence.NOT_OBSERVED, Existence.NOT_OBSERVED, enabled(c.canLogin()), false, false, observed(o)));
        }
        report.missing().forEach(m -> gap(sf.state().source(), m.subject(), m.reason()));
    }

    private void kubernetesCredentials(SourceFacts sf, Map<String, ObjectState> byId, Set<String> emitted) {
        CredentialsKubernetes.Report report = new CredentialsKubernetes().of(sf.state(), sf.objects());
        for (CredentialsKubernetes.Credential c : report.credentials()) {
            ObjectState o = byId.get(key(c.subject().type(), c.subject().nativeId()));
            if (o == null || !emitted.add(key(c.subject().type(), c.subject().nativeId()))) {
                continue; // one credential per ServiceAccount: G10 never judges a Secret's rotation
            }
            credentialRecords.add(new CredentialFacts.Credential(c.subject(), Kind.REFERENCED_SECRET, Expiry.NOT_OBSERVED,
                    Expiry.NOT_OBSERVED, Changed.NOT_OBSERVED, Persistence.NOT_OBSERVED, Existence.NOT_OBSERVED,
                    Optional.empty(), false, false, observed(o)));
        }
        report.missing().forEach(m -> gap(sf.state().source(), m.subject(), m.reason()));
    }

    /**
     * One not-observed credential for every covered-type object a complete reading no longer finds, so the present gate
     * closes its finding as absent. Only non-current objects: a current object the reader skipped is the dates-not-collected
     * case, which the grouped coverage gap handles, not a per-account not-evaluable.
     */
    private void absentSweep(SourceFacts sf, Set<String> covered, Set<String> emitted) {
        for (ObjectState o : sf.objects()) {
            if (!covered.contains(o.type()) || observed(o).standing() == io.identivyr.governance.Observed.Standing.CURRENT
                    || !emitted.add(key(o.type(), o.nativeId()))) {
                continue;
            }
            Kind kind = o.type().equals(Declarations.SERVICE_ACCOUNT) ? Kind.REFERENCED_SECRET : Kind.PASSWORD;
            credentialRecords.add(new CredentialFacts.Credential(ref(o), kind, Expiry.NOT_OBSERVED, Expiry.NOT_OBSERVED,
                    Changed.NOT_OBSERVED, Persistence.NOT_OBSERVED, Existence.NOT_OBSERVED, Optional.empty(), false, false, observed(o)));
        }
    }

    /** A gap a reader reported: the account where it names one, otherwise the source itself (dates not collected at all). */
    private void gap(String source, io.identivyr.access.EntityRef subject, String reason) {
        io.identivyr.access.EntityRef object = subject != null ? subject
                : new io.identivyr.access.EntityRef(source, "credential-coverage", source);
        credentialGaps.add(new CredentialFacts.Unobserved(object, reason));
    }

    private static Optional<Boolean> enabled(Boolean value) {
        return Optional.ofNullable(value);
    }

    private void people(SourceFacts source) {
        for (ObjectState o : source.objects()) {
            if (o.type().equals(Declarations.PERSON)) {
                Employment status = switch (values(o).getOrDefault("employment_status", "")) {
                    case "active" -> Employment.ACTIVE;
                    case "leave" -> Employment.LEAVE;
                    case "terminated" -> Employment.TERMINATED;
                    default -> Employment.UNRECOGNIZED;
                };
                people.add(new Person(ref(o), status, observed(o)));
            }
        }
    }

    private void directory(SourceFacts source) {
        for (ObjectState o : source.objects()) {
            Item item = new Item(o);
            switch (o.type()) {
                case Declarations.USER -> {
                    String name = item.text("sam_account_name");
                    Observed observed = item.observed();
                    accounts.add(new Account(ref(o), name, flag(values(o).get("account_disabled")).map(disabled -> !disabled),
                            association(o), observed));
                    // Not knowing whether it is a service account is not knowing that it is a person's.
                    if (!Optional.of(false).equals(flag(values(o).get("has_service_principal_name")))) {
                        item.bool("has_service_principal_name");
                        nonHumans.add(new NonHuman(ref(o), "", name, true, item.observed()));
                    }
                }
                case Declarations.COMPUTER -> {
                    String name = item.text("sam_account_name");
                    boolean service = item.bool("managed_service_account");
                    nonHumans.add(new NonHuman(ref(o), "", name, service, item.observed()));
                }
                case Declarations.GROUP -> {
                    String name = item.text("sam_account_name");
                    groups.add(new Group(ref(o), name, item.observed()));
                }
                default -> { }
            }
        }
    }

    /** Only {@code definitiveCurrent()} names a person (ADR-043 §6). Everything that is neither that nor a missing number is unsettled. */
    private Association association(ObjectState account) {
        String limit = uncorrelated.get(account.source());
        if (limit != null) {
            // It may be anybody's.
            return new Association(Link.UNSETTLED, Optional.empty(), Set.of(new Reason("correlation-over-bound", limit)));
        }
        PrincipalResult p = principals.get(new PrincipalRef(account.source(), account.type(), account.nativeId()));
        if (p == null) {
            return new Association(Link.UNSETTLED, Optional.empty(), Set.of(Reason.of("not-correlated")));
        }
        var a = p.association();
        if (a.definitiveCurrent()) {
            return new Association(Link.DEFINITIVE, Optional.of(person(a.anchor())),
                    codes(a.qualifications()));
        }
        Set<Reason> why = codes(a.reasons());
        why.add(Reason.of("association-" + code(a.outcome())));
        boolean noNumber = a.outcome() == CorrelationOutcome.UNRESOLVED && a.reasons().contains(IdentityReason.NO_IDENTIFIER);
        if (!noNumber) {
            why.add(Reason.of("association-evidence-" + code(a.currency())));
        }
        return noNumber ? new Association(Link.NO_IDENTIFIER, Optional.empty(), why)
                : new Association(Link.UNSETTLED, Optional.empty(), why, lead(a));
    }

    /**
     * Every person that the identifiers of an unsettled account are of. Without a rule nothing says which attribute is one. If a
     * source may be another one, its people or its accounts are not current, and the rules conclude nothing from them.
     */
    private static Lead lead(io.identivyr.identity.Results.Association a) {
        if (a.outcome() == CorrelationOutcome.UNSUPPORTED) {
            return Lead.UNDETERMINED;
        }
        Set<EntityRef> persons = new HashSet<>();
        if (a.anchor() != null) {
            persons.add(person(a.anchor()));
        }
        a.candidates().forEach(c -> persons.add(person(c.anchor())));
        return Lead.to(persons, !a.unresolvedValues().isEmpty() && !a.reasons().contains(IdentityReason.AUTHORITATIVE_SOURCE_INCOMPLETE));
    }

    private static EntityRef person(PrincipalRef anchor) {
        return new EntityRef(anchor.source(), anchor.type(), anchor.nativeId());
    }

    /** @param wide whether the declarations also list the ClusterRoleBindings: without a list there is nothing to compare them with */
    private void cluster(SourceFacts source, boolean wide) {
        Map<String, ObjectState> subjects = new HashMap<>();
        Map<String, List<RelationshipState>> links = new HashMap<>();
        source.objects().stream().filter(o -> o.type().equals(BINDING_SUBJECT)).forEach(o -> subjects.put(o.nativeId(), o));
        source.relationships().stream().filter(r -> r.type().equals(HAS_SUBJECT) && binding(r.from().type(), wide)
                && r.to().type().equals(BINDING_SUBJECT)).forEach(r -> links.computeIfAbsent(r.from().nativeId(), k -> new ArrayList<>()).add(r));
        for (ObjectState o : source.objects()) {
            Item item = new Item(o);
            if (o.type().equals(Declarations.SERVICE_ACCOUNT)) {
                String namespace = item.text("namespace");
                String name = item.text("name");
                nonHumans.add(new NonHuman(ref(o), namespace, name, true, item.observed()));
            } else if (binding(o.type(), wide)) {
                String namespace = o.type().equals(Declarations.ROLE_BINDING) ? item.text("namespace") : "";
                String name = item.text("name");
                RoleRef role = new RoleRef(item.text("role_ref_kind"), item.text("role_ref_name"));
                int count = item.count("subject_count");
                bindings.add(new Binding(ref(o), namespace, name, role, count,
                        subjects(links.getOrDefault(o.nativeId(), List.of()), subjects), item.observed()));
            }
        }
    }

    private static boolean binding(String type, boolean wide) {
        return type.equals(Declarations.ROLE_BINDING) || wide && type.equals(Declarations.CLUSTER_ROLE_BINDING);
    }

    /** @param whole whether the declarations list its memberships and privileges: without a list there is nothing to compare them with */
    private void databaseServer(SourceFacts source, boolean whole) {
        for (ObjectState o : source.objects()) {
            if (o.type().equals(Declarations.DATABASE_ROLE)) {
                Item item = new Item(o);
                String name = item.text("name");
                boolean canLogin = item.bool("can_login");
                loginRoles.add(new LoginRole(ref(o), name, canLogin, item.observed()));
            }
        }
        if (whole) {
            databasePrivileges(source);
        }
    }

    private void databasePrivileges(SourceFacts source) {
        Links links = new Links(source);
        for (ObjectState o : source.objects()) {
            Item item = new Item(o);
            switch (o.type()) {
                case "pg.database" -> named(o, item, ObjectKind.DATABASE, "", "", links);
                case "pg.schema" -> named(o, item, ObjectKind.SCHEMA, item.text("database"), "", links);
                case "pg.relation" -> named(o, item, ObjectKind.RELATION, item.text("database"), item.text("schema"), links);
                case "pg.membership" -> {
                    RoleOptions options = new RoleOptions(item.bool("admin_option"), item.bool("inherit_option"), item.bool("set_option"));
                    databaseMemberships.add(new RoleMembership(ref(o), links.only("pg.granted-role", o), links.only("pg.member", o),
                            links.only("pg.granted-by", o), options, item.observed()));
                }
                case ACL_ENTRY -> {
                    if (!NOT_JUDGED.contains(item.text("object_kind"))) {
                        grant(o, item, links);
                    }
                }
                default -> { }
            }
        }
    }

    private void named(ObjectState o, Item item, ObjectKind kind, String database, String schema, Links links) {
        String name = item.text("name");
        String privileges = item.text("acl_state");
        if (!Set.of("default", "empty", "explicit").contains(privileges)) {
            item.unusable("acl_state");
        }
        boolean whole = !name.isEmpty() && (kind == ObjectKind.DATABASE || !database.isEmpty()) && (kind != ObjectKind.RELATION || !schema.isEmpty());
        databaseObjects.add(new NamedObject(ref(o), whole ? Optional.of(new ObjectName(kind, database, schema, name)) : Optional.empty(),
                privileges.equals("default"), links.only("pg.owned-by", o), item.observed()));
    }

    private void grant(ObjectState o, Item item, Links links) {
        Set<String> granted = list(item.text("privileges"));
        // The connector writes it only if there is one.
        Set<String> grantable = list(values(o).getOrDefault("grantable", ""));
        if (granted.isEmpty() || !granted.containsAll(grantable)) {
            item.unusable("privileges");
            grantable = Set.of();
        }
        boolean toPublic = item.bool("grantee_public");
        Optional<Reference> grantee = links.only("pg.acl-grantee", o);
        if (toPublic && grantee.isPresent()) {
            item.unusable("grantee_public");
            toPublic = false;
            grantee = Optional.empty();
        }
        databaseGrants.add(new PrivilegeGrant(ref(o), links.only("pg.acl-on", o), toPublic, grantee, links.only("pg.acl-grantor", o),
                Privileges.of(granted, grantable), item.observed()));
    }

    /** What a midPoint decided. A link that is no longer there is kept: it says who had an account, and that a role was taken away. */
    private void midpoint(SourceFacts source) {
        Map<List<String>, List<RelationshipState>> links = new HashMap<>();
        source.relationships().forEach(r -> links.computeIfAbsent(List.of(r.type(), r.from().nativeId()), k -> new ArrayList<>(2)).add(r));
        Map<String, ObjectState> assignments = new HashMap<>();
        source.objects().stream().filter(o -> o.type().equals("midpoint.assignment")).forEach(o -> assignments.put(o.nativeId(), o));
        for (ObjectState o : source.objects()) {
            Item item = new Item(o);
            switch (o.type()) {
                case "midpoint.person" -> midpointPeople.add(new MidpointFacts.Person(ref(o), item.state("effective_status"), item.changedAt(),
                        references(links, "midpoint.has-account", o), references(links, "midpoint.has-role", o), given(links, assignments, o),
                        item.observed()));
                case "midpoint.role" -> midpointRoles.add(new MidpointFacts.Role(ref(o), item.changedAt(),
                        references(links, "midpoint.projects-to", o), item.observed()));
                case "midpoint.account" -> midpointAccounts.add(remembered(o, item.state("administrative_status")));
                case "midpoint.directory-group" -> midpointGroups.add(remembered(o, Optional.empty()));
                default -> { }
            }
        }
    }

    /** midPoint keeps an account that it knows to be gone for a while, marked, and says so of one that it has yet to make. */
    private static MidpointFacts.DirectoryObject remembered(ObjectState o, Optional<Boolean> enabled) {
        Map<String, String> values = values(o);
        return new MidpointFacts.DirectoryObject(ref(o), Optional.ofNullable(values.get("directory_object_guid")),
                !"true".equals(values.get("dead")) && !"false".equals(values.get("exists")), enabled, observed(o));
    }

    private static List<Reference> references(Map<List<String>, List<RelationshipState>> links, String type, ObjectState from) {
        return links.getOrDefault(List.of(type, from.nativeId()), List.of()).stream()
                .map(r -> new Reference(new EntityRef(r.source(), r.to().type(), r.to().nativeId()), observed(r))).toList();
    }

    private static List<MidpointFacts.Given> given(Map<List<String>, List<RelationshipState>> links, Map<String, ObjectState> assignments, ObjectState person) {
        List<MidpointFacts.Given> out = new ArrayList<>();
        for (Reference a : references(links, "midpoint.has-assignment", person)) {
            ObjectState assignment = assignments.get(a.to().nativeId());
            if (assignment != null) {
                MidpointFacts.Origin origin = switch (values(assignment).getOrDefault("origin", "")) {
                    case "given" -> MidpointFacts.Origin.GIVEN;
                    case "by-rule" -> MidpointFacts.Origin.BY_RULE;
                    case "from-directory" -> MidpointFacts.Origin.FROM_DIRECTORY;
                    default -> MidpointFacts.Origin.UNKNOWN;
                };
                references(links, "midpoint.gives", assignment).forEach(role -> out.add(
                        new MidpointFacts.Given(a.to(), role.to(), origin, role.link(), observed(assignment))));
            }
        }
        return out;
    }

    private static Set<String> list(String value) {
        Set<String> out = new TreeSet<>(List.of(value.split(",")));
        out.remove("");
        return out;
    }

    /** The relationships of a source by the object they start from. */
    private static final class Links {

        private final Map<List<String>, List<RelationshipState>> from = new HashMap<>();
        /** Also those that are no longer there. */
        private final Map<List<String>, List<RelationshipState>> everFrom = new HashMap<>();

        Links(SourceFacts source) {
            for (RelationshipState r : source.relationships()) {
                List<String> key = List.of(r.type(), r.from().type(), r.from().nativeId());
                everFrom.computeIfAbsent(key, k -> new ArrayList<>(1)).add(r);
                // An owner of before is not a second owner. One that may still be there is.
                if (r.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN) {
                    from.computeIfAbsent(key, k -> new ArrayList<>(1)).add(r);
                }
            }
        }

        /** The other end, or nothing if there is not exactly one. Of an object that is no longer there, the one last seen. */
        Optional<Reference> only(String type, ObjectState o) {
            List<RelationshipState> all = (o.applicability() == Applicability.NOT_OBSERVED_IN_COMPLETE_RUN ? everFrom : from)
                    .getOrDefault(List.of(type, o.type(), o.nativeId()), List.of());
            return all.size() != 1 ? Optional.empty() : Optional.of(new Reference(
                    new EntityRef(o.source(), all.getFirst().to().type(), all.getFirst().to().nativeId()), observed(all.getFirst())));
        }
    }

    /**
     * The subjects that can be told apart. One that was not observed, is incomplete or cannot be told from another is
     * left out: the binding then has fewer subjects than it counts, and is not judged.
     */
    private static List<SubjectLink> subjects(List<RelationshipState> links, Map<String, ObjectState> objects) {
        Map<Subject, SubjectLink> out = new HashMap<>();
        Set<Subject> confused = new HashSet<>();
        for (RelationshipState r : links) {
            ObjectState o = objects.get(r.to().nativeId());
            if (o == null) {
                continue;
            }
            Item item = new Item(o);
            String kind = item.text("kind");
            // Only a service account has one: without it, it would be taken for another subject than the approved one.
            String namespace = kind.equals("ServiceAccount") ? item.text("namespace") : values(o).getOrDefault("namespace", "");
            Subject subject = new Subject(kind, namespace, item.text("name"));
            // The connector states it only above one. A wrong guess is harmless: the sum must be the binding's own count.
            int occurrences = values(o).containsKey("occurrences") ? item.count("occurrences") : 1;
            Observed observed = item.observed();
            if (occurrences > 0 && out.put(subject, new SubjectLink(subject, occurrences, observed(r), observed)) != null) {
                confused.add(subject);
            }
        }
        out.keySet().removeAll(confused);
        return List.copyOf(out.values());
    }

    private void coverage(SourceState source, List<CoverageEntryState> entries, Set<Reason> notLoaded) {
        for (CoverageEntryState e : entries) {
            DependencySet one = DependencySet.of(List.of(DependencySet.Entry.of(source, e)));
            Set<Reason> blocking = new TreeSet<>(one.blocking());
            blocking.addAll(notLoaded);
            if (e.latestCoverage() == null) {
                blocking.add(Reason.of("coverage-not-recorded"));
            }
            if (MEMBERSHIPS.contains(e.entry().type())) {
                // Even if everybody observed is admitted: a list read by such a connector may hide a member.
                DirectoryMembershipEvaluator.superseded(e).ifPresent(blocking::add);
            }
            Set<Reason> qualifying = e.freshness() == null ? Set.of() : one.qualifying();
            coverage.add(new Coverage(source.source(), e.entry().partition() == null ? NO_PARTITION : e.entry().partition(),
                    e.entry().type(), e.latestCoverage() == null ? null : e.latestCoverage().run().runId(), blocking, qualifying));
        }
    }

    // --- One object -----------------------------------------------------------------------------------------

    /** Reads the values a rule needs; the ones that are missing make the object not current. */
    private static final class Item {

        private final ObjectState state;
        private final Set<Reason> missing = new TreeSet<>();

        Item(ObjectState state) {
            this.state = state;
        }

        String text(String fact) {
            String v = values(state).get(fact);
            if (v == null) {
                missing.add(new Reason("fact-not-observed", fact));
                return "";
            }
            return v;
        }

        boolean bool(String fact) {
            Optional<Boolean> v = flag(values(state).get(fact));
            if (v.isEmpty()) {
                missing.add(new Reason("fact-not-observed", fact));
            }
            return v.orElse(false);
        }

        /** midPoint's state of a person or an account; empty if it is another one or was not said. */
        Optional<Boolean> state(String fact) {
            return switch (values(state).getOrDefault(fact, "")) {
                case "enabled" -> Optional.of(true);
                case "disabled", "archived" -> Optional.of(false);
                default -> Optional.empty();
            };
        }

        /** When midPoint made the object or last changed it. */
        Optional<Instant> changedAt() {
            Optional<Instant> last = Optional.empty();
            for (String fact : List.of("created_at", "modified_at")) {
                String v = values(state).get(fact);
                if (v != null) {
                    try {
                        Instant at = Instant.parse(v);
                        last = Optional.of(last.filter(at::isBefore).orElse(at));
                    } catch (DateTimeParseException e) {
                        unusable(fact);
                    }
                }
            }
            return last;
        }

        /** The value is there, and is not one that the connector writes. */
        void unusable(String fact) {
            missing.add(new Reason("fact-not-recognized", fact));
        }

        /** A count, or 0 with the object no longer current. */
        int count(String fact) {
            String v = values(state).get(fact);
            if (v != null && v.matches("[0-9]{1,9}")) {
                return Integer.parseInt(v);
            }
            missing.add(new Reason("fact-not-observed", fact));
            return 0;
        }

        Observed observed() {
            Observed o = ObservedFacts.observed(state);
            return missing.isEmpty() ? o : weaker(o, missing);
        }
    }

    private static Observed observed(ObjectState o) {
        return observed(o.partition(), o.applicability(), o.findings(), o.latestObservation(), o.evidence());
    }

    private static Observed observed(RelationshipState r) {
        return observed(r.partition(), r.applicability(), r.findings(), r.latestObservation(), r.evidence());
    }

    private static Observed observed(String partition, Applicability applicability, List<Finding> findings, LatestObservation latest,
            ItemEvidence evidence) {
        Standing standing = switch (applicability) {
            case CONTEMPORARY -> Standing.CURRENT;
            case UNCERTAIN -> Standing.QUALIFIED;
            case UNKNOWN -> Standing.UNKNOWN;
            case NOT_OBSERVED_IN_COMPLETE_RUN -> Standing.NOT_OBSERVED;
            case HISTORICAL_ONLY -> Standing.OUT_OF_SCOPE;
        };
        FreshnessState state = evidence.positiveFreshness() == null ? FreshnessState.UNDETERMINED : evidence.positiveFreshness().state();
        Age age = switch (state) {
            case FRESH -> Age.FRESH;
            case STALE -> Age.STALE;
            case NEVER_OBSERVED, UNDETERMINED -> Age.UNDETERMINED;
        };
        Set<Reason> reasons = new TreeSet<>();
        for (Finding f : findings) {
            reasons.add(f.detail() == null ? Reason.of(f.code()) : new Reason(f.code(), f.detail()));
        }
        if (standing == Standing.CURRENT && age != Age.FRESH) {
            standing = Standing.QUALIFIED;
            reasons.add(Reason.of("evidence-not-fresh"));
        }
        if (standing == Standing.QUALIFIED && reasons.isEmpty()) {
            // A reservation without a name would read as no reservation.
            reasons.add(Reason.of("reservation-not-named"));
        }
        return new Observed(partition, standing, reasons, latest.runId(), latest.observationId(), latest.runReceivedAt(), age);
    }

    private static Observed weaker(Observed o, Set<Reason> why) {
        Set<Reason> reasons = new TreeSet<>(o.reasons());
        reasons.addAll(why);
        return new Observed(o.partition(), o.standing() == Standing.CURRENT ? Standing.QUALIFIED : o.standing(), reasons, o.runId(),
                o.observationId(), o.since(), o.age());
    }

    private static Map<String, String> values(ObjectState o) {
        return o.applicableVersion() == null ? Map.of() : o.applicableVersion().facts();
    }

    private static Optional<Boolean> flag(String v) {
        return "true".equals(v) ? Optional.of(true) : "false".equals(v) ? Optional.of(false) : Optional.empty();
    }

    private static EntityRef ref(ObjectState o) {
        return new EntityRef(o.source(), o.type(), o.nativeId());
    }

    private static Set<Reason> codes(Collection<IdentityReason> reasons) {
        Set<Reason> out = new TreeSet<>();
        reasons.forEach(r -> out.add(Reason.of(r.code())));
        return out;
    }

    private static String code(Enum<?> e) {
        return e.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
    }
}
