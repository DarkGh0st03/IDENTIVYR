package io.identivyr.access.kubernetes;

import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.KubernetesFacts.Binding;
import io.identivyr.access.kubernetes.KubernetesFacts.Evidence;
import io.identivyr.access.kubernetes.KubernetesFacts.Role;
import io.identivyr.access.kubernetes.KubernetesFacts.RuleItem;
import io.identivyr.access.kubernetes.KubernetesFacts.SubjectItem;
import io.identivyr.access.kubernetes.RbacWalk.Match;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * What a ServiceAccount reaches directly (FR-049, ADR-056 §12): one line for each rule through each binding, as the rule is written.
 *
 * <p>No rule of access is decided here. {@link RbacWalk} finds the rules, as it does for the forward question, and {@link RuleParts} asks
 * of each what the forward question would say of its parts. What a rule does not give, or may not give, is on its line. What
 * could be missing from the list is in {@link Answer#why()}: an empty list never means "nothing" by itself.
 *
 * <p>Only a ServiceAccount: all its groups follow from its name. Of any other user nobody observes the groups.
 */
public final class KubernetesReach {

    public static final String NAME = "kubernetes-rbac-reach";
    public static final String VERSION = "1";
    /** How many lines an answer has at most; with one more it is refused, and never cut. */
    public static final int MAX_LINES = 1_000;
    /** How many values the lines of an answer write at most: verbs, groups, resources, names, URLs and those of the parts. */
    public static final int MAX_VALUES = 20_000;
    /** How many bindings that were not examined are named; beyond it they are only counted. */
    public static final int MAX_NOT_EVALUATED = 1_000;
    private static final int MAX_NAMED = KubernetesRbacEvaluator.MAX_NAMED;
    /** As for the forward question: what an answer takes that finds nothing, and what a derivation takes. */
    private static final int ANSWER = 50;
    private static final int DERIVATION = 20;
    private static final String NAMESPACE = "namespace:";

    /** An API group and a resource of a rule, as they are written there. */
    public record Target(String apiGroup, String resource) {
    }

    /**
     * Every one of these verbs, on every one of these resources or URLs, for every one of these names; no name: whatever the name. A part
     * about a resource does not speak of its subresources, except where the reason is {@code resource-of-the-whole-cluster}.
     */
    public record Part(String reason, List<String> verbs, List<Target> resources, List<String> names, List<String> urls) {

        int values() {
            return 1 + verbs.size() + 2 * resources.size() + names.size() + urls.size();
        }
    }

    /** By which name or group the account is a subject of a binding. {@code usable}: every premise of this way is. */
    public record Way(String kind, String name, EntityRef subject, boolean usable) {
    }

    /** The lists of a rule, as they are written. */
    public record Written(List<String> verbs, List<String> apiGroups, List<String> resources, List<String> names, List<String> urls) {

        int values() {
            return verbs.size() + apiGroups.size() + resources.size() + names.size() + urls.size();
        }
    }

    /**
     * One rule through one binding.
     *
     * @param confirmed whether the account has what the rule gives; otherwise it is not known, and {@code reasons} say why
     * @param currency {@code null} if it is not known
     * @param namespace where it holds, or {@code null} for the whole cluster
     * @param notGranted what of the rule the forward question denies, or what is no request
     * @param undecided what of it the forward question answers with UNKNOWN
     * @param uncertain what of it is granted, but rests on something that nobody observed
     */
    public record Line(boolean confirmed, Currency currency, Set<Reason> reasons, String namespace, EntityRef binding, List<Way> ways,
            EntityRef role, String roleName, EntityRef rule, Written written, List<Part> notGranted, List<Part> undecided, List<Part> uncertain) {

        int values() {
            return written.values() + ways.size() + Stream.of(notGranted, undecided, uncertain).flatMap(List::stream).mapToInt(Part::values).sum();
        }
    }

    /** Rules of the account's roles that give nothing where they are bound, and how many have each reason; one can have several. */
    public record WithoutEffect(int rules, Map<String, Integer> reasons) {
    }

    /** Bindings that the work did not suffice for: all of them by name, or none and only how many are in each namespace. */
    public record NotEvaluated(List<EntityRef> bindings, Map<String, Integer> count) {

        /** Whether there are more than are named. */
        public boolean onlyCounted() {
            return bindings.isEmpty() && !count.isEmpty();
        }
    }

    /**
     * @param accountObserved whether the account itself is known to exist; what is granted to its name is listed either way
     * @param within the namespace that was asked about besides the whole cluster, or {@code null} for every one that is read
     * @param complete whether the current evidence leaves out no direct grant within that boundary
     * @param why it is not complete; empty if it is
     */
    public record Answer(EntityRef account, boolean accountObserved, String within, boolean complete, Set<Reason> why, List<Line> lines,
            WithoutEffect withoutEffect, NotEvaluated notEvaluated) {
    }

    private final int maxLines;
    private final int maxValues;

    public KubernetesReach() {
        this(MAX_LINES, MAX_VALUES);
    }

    KubernetesReach(int maxLines, int maxValues) {
        this.maxLines = maxLines;
        this.maxValues = maxValues;
    }

    /** What is taken as given about the cluster is what the forward question takes. */
    public static EvaluationProvenance provenance(EvaluationContext context, String source) {
        return EvaluationProvenance.of(context, List.of(source), NAME, VERSION, KubernetesRbacEvaluator.DOMAIN, Map.of());
    }

    /** Whether it can be asked about this user name. */
    public static boolean supports(String user) {
        return KubernetesUser.of(user).account().isPresent();
    }

    /**
     * @param within a namespace, or {@code null}: every namespace that is read. The bindings of the whole cluster always count
     * @throws EvaluationRefusedException if the list is longer than one answer may be
     */
    public Answer of(String user, String within, KubernetesFacts facts, Work work) {
        KubernetesUser account = KubernetesUser.of(user);
        if (account.account().isEmpty()) {
            throw new IllegalArgumentException("only a ServiceAccount can be asked about: the groups of another user are not observed");
        }
        return new Listing(account, within, facts, work).run();
    }

    private final class Listing implements RbacWalk.Found {

        /** One rule of a role, as one binding gives it. */
        private record Given(Role role, RuleItem rule, RbacRule read, Map<String, Way> ways, List<List<Step>> derivations, Set<Reason> open) {
        }

        private final KubernetesUser user;
        private final String within;
        private final KubernetesFacts facts;
        private final Work work;
        private final RbacWalk walk;
        private final EntityRef who;

        private final Map<String, Set<Reason>> why = new TreeMap<>();
        private final List<Line> lines = new ArrayList<>();
        private int values;
        private int withoutEffect;
        private final Map<String, Integer> withoutEffectReasons = new TreeMap<>();

        /** What the binding under examination gives. Nothing of it counts before all of it is examined. */
        private final Map<String, Given> given = new LinkedHashMap<>();
        private final Set<Reason> doubts = new TreeSet<>();
        /** What a rule gives depends on the rule and on the namespace of the binding only, and many bindings can name one role. */
        private final Map<String, RuleParts> known = new HashMap<>();

        Listing(KubernetesUser user, String within, KubernetesFacts facts, Work work) {
            this.user = user;
            this.within = within;
            this.facts = facts;
            this.work = work;
            // A bound on the work of the whole question is enough: the walk of the forward question has one of its own.
            this.walk = new RbacWalk(facts, user, Set.of(), true, work, Integer.MAX_VALUE, this);
            this.who = new EntityRef(facts.source(), KubernetesRequest.USER, user.name());
        }

        Answer run() {
            List<String> places = new ArrayList<>(List.of(KubernetesFacts.CLUSTER));
            if (within != null) {
                places.add(NAMESPACE + within);
            } else {
                facts.partitionsWithBindings().stream().filter(p -> !p.equals(KubernetesFacts.CLUSTER)).forEach(places::add);
                because(Reason.of("only-configured-namespaces"));
            }
            List<Binding> bindings = places.stream().flatMap(p -> facts.bindings(p).stream()).toList();
            List<Binding> left = bindings;
            try {
                work.steps(ANSWER);
                work.steps(facts.entries().size());
                while (!left.isEmpty()) {
                    examine(left.getFirst());
                    left = left.subList(1, left.size());
                }
            } catch (Work.ExhaustedException e) {
                because(Reason.of("work-limit-reached"));
            }
            coverage(places).omissions().forEach(this::because);
            Set<Reason> reasons = new TreeSet<>();
            why.values().forEach(reasons::addAll);
            return new Answer(who, facts.observed(user.account().orElseThrow()), within, reasons.isEmpty(), Collections.unmodifiableSet(reasons),
                    List.copyOf(lines), new WithoutEffect(withoutEffect, Collections.unmodifiableMap(withoutEffectReasons)), rest(left));
        }

        /** The entries that say whether a binding, a role or a part of one can be missing. */
        private DependencySet coverage(List<String> places) {
            Set<String> partitions = new TreeSet<>(places);
            if (within == null) {
                facts.entries().stream().map(e -> e.state().entry().partition()).filter(p -> p != null && p.startsWith(NAMESPACE)).forEach(partitions::add);
            }
            Map<EntryKey, DependencySet.Entry> reported = new HashMap<>();
            facts.entries().forEach(e -> reported.put(e.state().entry(), e));
            List<DependencySet.Entry> found = new ArrayList<>();
            Set<DependencySet.Missing> missing = new TreeSet<>();
            for (String p : partitions) {
                for (EntryKey key : KubernetesRbacEvaluator.entries(p)) {
                    Optional.ofNullable(reported.get(key)).ifPresentOrElse(found::add, () -> missing.add(new DependencySet.Missing(facts.source(), key)));
                }
            }
            return new DependencySet(found, missing);
        }

        private NotEvaluated rest(List<Binding> left) {
            Map<String, Integer> count = new TreeMap<>();
            left.forEach(b -> count.merge(Optional.ofNullable(namespace(b)).orElse(""), 1, Integer::sum));
            return new NotEvaluated(left.size() > MAX_NOT_EVALUATED ? List.of() : left.stream().map(b -> ref(b.item())).toList(),
                    Collections.unmodifiableMap(count));
        }

        private void because(Reason r) {
            Set<Reason> of = why.computeIfAbsent(r.code(), k -> new TreeSet<>());
            if (of.size() < MAX_NAMED) {
                of.add(r);
            } else if (!of.contains(r)) {
                of.add(new Reason("more-reasons", r.code()));
            }
        }

        /** The place of a binding: its namespace, or {@code null} for the whole cluster. */
        private static String namespace(Binding b) {
            return b.partition().equals(KubernetesFacts.CLUSTER) ? null : b.partition().substring(NAMESPACE.length());
        }

        private void examine(Binding b) {
            given.clear();
            doubts.clear();
            walk.binding(b);
            List<Line> own = new ArrayList<>();
            List<List<Part>> nothing = new ArrayList<>();
            for (Given g : given.values()) {
                work.step();
                String key = g.rule().item().id() + " " + namespace(b);
                RuleParts parts = known.get(key);
                if (parts == null) {
                    parts = RuleParts.of(g.read(), namespace(b), work);
                    known.put(key, parts);
                }
                if (parts.granted() || !parts.undecided().isEmpty()) {
                    own.add(line(b, g, parts));
                } else {
                    nothing.add(parts.notGranted());
                }
            }
            // From here on nothing can run out.
            own.forEach(this::add);
            withoutEffect += nothing.size();
            nothing.forEach(parts -> parts.stream().map(Part::reason).distinct().forEach(r -> withoutEffectReasons.merge(r, 1, Integer::sum)));
            doubts.forEach(this::because);
        }

        private void add(Line line) {
            lines.add(line);
            values += line.values();
            if (lines.size() > maxLines) {
                throw new EvaluationRefusedException("reach-max-lines");
            }
            if (values > maxValues) {
                throw new EvaluationRefusedException("reach-max-values");
            }
        }

        @Override
        public void rule(Binding b, SubjectItem s, Match m, Role role, RuleItem rule, boolean ambiguous) {
            if (m == Match.NOT_READABLE) {
                open(s == null ? "facts-incomplete" : "facts-not-readable", s == null || s.item() == null ? b.item() : s.item());
                return;
            }
            if (rule.rule().isEmpty()) {
                open("facts-not-readable", rule.item() == null ? role.item() : rule.item());
                return;
            }
            Given g = given.computeIfAbsent(role.item().id() + " " + rule.item().id(),
                    k -> new Given(role, rule, rule.rule().get(), new LinkedHashMap<>(), new ArrayList<>(), new TreeSet<>()));
            List<Evidence> premises = RbacWalk.premises(b, s, role, rule);
            List<Evidence> unusable = premises.stream().filter(p -> !p.usable()).toList();
            boolean usable = !ambiguous && unusable.isEmpty();
            if (ambiguous) {
                g.open().add(about("ambiguous-name", role.item()));
            }
            unusable.forEach(p -> g.open().add(about("premise-unknown", p)));
            if (usable) {
                work.steps(DERIVATION);
                g.derivations().add(walk.derivation(who, ref(rule.item()), b, s, m, role, rule, premises, null));
            }
            // A list of subjects can hold one name twice.
            g.ways().merge(s.kind() + " " + s.name(), new Way(s.kind(), s.name(), ref(s.item()), usable), (a, c) -> a.usable() ? a : c);
        }

        @Override
        public void open(String code, Evidence about) {
            work.step();
            doubts.add(about(code, about));
        }

        @Override
        public void noRole(Binding b) {
            doubts.add(about("role-not-found", b.item()));
        }

        private Line line(Binding b, Given g, RuleParts parts) {
            Optional<List<Step>> best = g.derivations().stream().min(PREFERENCE);
            boolean confirmed = best.isPresent() && parts.granted();
            Set<Reason> reasons = new TreeSet<>();
            boolean contemporary = true;
            if (confirmed) {
                for (Step s : best.get()) {
                    contemporary &= s.kind() == StepKind.RULE || s.applicability() == Applicability.CONTEMPORARY;
                    s.findings().forEach(f -> reasons.add(new Reason(f, name(s.from()) + (s.from().equals(s.to()) ? "" : ">" + name(s.to())))));
                }
                contemporary &= parts.uncertain().isEmpty();
                parts.uncertain().forEach(p -> reasons.add(about(p.reason(), g.rule().item())));
            } else {
                reasons.addAll(best.isPresent() ? Set.of() : g.open());
                if (!parts.granted()) {
                    parts.undecided().forEach(p -> reasons.add(about(p.reason(), g.rule().item())));
                }
            }
            RbacRule r = g.read();
            return new Line(confirmed, !confirmed ? null : contemporary ? Currency.CONTEMPORARY : Currency.UNCERTAIN, Collections.unmodifiableSet(reasons),
                    namespace(b), ref(b.item()), List.copyOf(g.ways().values()), ref(g.role().item()), b.role().name(), ref(g.rule().item()),
                    new Written(r.verbs(), r.apiGroups(), r.resources(), r.names(), r.urls()), parts.notGranted(), parts.undecided(), parts.uncertain());
        }

        private EntityRef ref(Evidence e) {
            return new EntityRef(facts.source(), e.type(), e.id());
        }
    }

    private static Reason about(String code, Evidence e) {
        return new Reason(code, e.type() + "/" + e.id());
    }

    private static String name(EntityRef e) {
        return e.type() + "/" + e.nativeId();
    }

    /** As the forward question chooses: what is contemporary first, then the shortest. */
    private static final Comparator<List<Step>> PREFERENCE = Comparator
            .<List<Step>>comparingLong(w -> w.stream().filter(s -> s.applicability() == Applicability.UNCERTAIN).count())
            .thenComparingInt(List::size)
            .thenComparing(w -> w.stream().map(s -> name(s.to())).collect(Collectors.joining(" ")));
}
