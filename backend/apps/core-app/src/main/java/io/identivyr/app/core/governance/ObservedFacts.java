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
import io.identivyr.governance.Declarations;
import io.identivyr.governance.Facts;
import io.identivyr.governance.Facts.Account;
import io.identivyr.governance.Facts.Association;
import io.identivyr.governance.Facts.Binding;
import io.identivyr.governance.Facts.Coverage;
import io.identivyr.governance.Facts.Employment;
import io.identivyr.governance.Facts.Group;
import io.identivyr.governance.Facts.Link;
import io.identivyr.governance.Facts.NonHuman;
import io.identivyr.governance.Facts.Person;
import io.identivyr.governance.Facts.RoleRef;
import io.identivyr.governance.Facts.Subject;
import io.identivyr.governance.Facts.SubjectLink;
import io.identivyr.governance.Observed;
import io.identivyr.governance.Observed.Age;
import io.identivyr.governance.Observed.Standing;
import io.identivyr.identity.IdentityReason;
import io.identivyr.identity.PrincipalRef;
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
    /** A partition no object can have: such an entry supports no absence. */
    private static final String NO_PARTITION = "(no partition)";

    private final Loaded loaded;
    private final Map<PrincipalRef, PrincipalResult> principals = new HashMap<>();
    private final List<Person> people = new ArrayList<>();
    private final List<Account> accounts = new ArrayList<>();
    private final List<NonHuman> nonHumans = new ArrayList<>();
    private final List<Binding> bindings = new ArrayList<>();
    private final List<Group> groups = new ArrayList<>();
    /** What only the directory's own evaluator can judge. */
    private static final Set<String> MEMBERSHIPS = Set.of("ad.member-of", "ad.primary-group");

    private final List<Coverage> coverage = new ArrayList<>();

    private final Map<String, LeftOut> leftOut;
    private final Map<String, String> uncorrelated;

    private ObservedFacts(Fitted sources, Collection<PrincipalResult> correlated, Map<String, String> uncorrelated) {
        this.loaded = sources.loaded();
        this.leftOut = sources.leftOut();
        this.uncorrelated = uncorrelated;
        correlated.forEach(p -> principals.put(p.ref(), p));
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

    private Facts facts(Declarations declared) {
        loaded(declared.people()).ifPresent(this::people);
        declared.directories().forEach(d -> loaded(d).ifPresent(this::directory));
        declared.clusters().forEach(c -> loaded(c).ifPresent(this::cluster));
        loaded.sources().values().forEach(s -> coverage(s.state(), s.coverage(), Set.of()));
        // Its entries stay, and none of them supports anything: an empty source with a clean reading would say that nothing is there.
        leftOut.values().forEach(s -> coverage(s.state(), s.coverage(), Set.of(new Reason("source-over-bound", limit(s.limit())))));
        // The epochs of every source, also undeclared: the correlation read them all.
        return new Facts(loaded.context().evaluatedAt(), loaded.context().configurationDigest(), loaded.context().epochs(),
                people, accounts, nonHumans, bindings, groups, coverage);
    }

    private Optional<SourceFacts> loaded(String source) {
        SourceFacts facts = loaded.sources().get(source);
        if (facts == null && !leftOut.containsKey(source)) {
            throw new IllegalStateException("a declared source was neither loaded nor left out");
        }
        return Optional.ofNullable(facts);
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
            return new Association(Link.DEFINITIVE, Optional.of(new EntityRef(a.anchor().source(), a.anchor().type(), a.anchor().nativeId())),
                    codes(a.qualifications()));
        }
        Set<Reason> why = codes(a.reasons());
        why.add(Reason.of("association-" + code(a.outcome())));
        boolean noNumber = a.outcome() == CorrelationOutcome.UNRESOLVED && a.reasons().contains(IdentityReason.NO_IDENTIFIER);
        if (!noNumber) {
            why.add(Reason.of("association-evidence-" + code(a.currency())));
        }
        return new Association(noNumber ? Link.NO_IDENTIFIER : Link.UNSETTLED, Optional.empty(), why);
    }

    private void cluster(SourceFacts source) {
        Map<String, ObjectState> subjects = new HashMap<>();
        Map<String, List<RelationshipState>> links = new HashMap<>();
        source.objects().stream().filter(o -> o.type().equals(BINDING_SUBJECT)).forEach(o -> subjects.put(o.nativeId(), o));
        source.relationships().stream().filter(r -> r.type().equals(HAS_SUBJECT) && r.from().type().equals(Declarations.ROLE_BINDING)
                && r.to().type().equals(BINDING_SUBJECT)).forEach(r -> links.computeIfAbsent(r.from().nativeId(), k -> new ArrayList<>()).add(r));
        for (ObjectState o : source.objects()) {
            Item item = new Item(o);
            if (o.type().equals(Declarations.SERVICE_ACCOUNT)) {
                String namespace = item.text("namespace");
                String name = item.text("name");
                nonHumans.add(new NonHuman(ref(o), namespace, name, true, item.observed()));
            } else if (o.type().equals(Declarations.ROLE_BINDING)) {
                String namespace = item.text("namespace");
                String name = item.text("name");
                RoleRef role = new RoleRef(item.text("role_ref_kind"), item.text("role_ref_name"));
                int count = item.count("subject_count");
                bindings.add(new Binding(ref(o), namespace, name, role, count,
                        subjects(links.getOrDefault(o.nativeId(), List.of()), subjects), item.observed()));
            }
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
