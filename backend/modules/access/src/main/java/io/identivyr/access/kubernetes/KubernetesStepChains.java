package io.identivyr.access.kubernetes;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Condition;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.Step;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.KubernetesFacts.Binding;
import io.identivyr.access.kubernetes.KubernetesFacts.Evidence;
import io.identivyr.access.kubernetes.KubernetesFacts.Role;
import io.identivyr.access.kubernetes.KubernetesFacts.RuleItem;
import io.identivyr.access.kubernetes.KubernetesFacts.ServiceAccounts;
import io.identivyr.access.kubernetes.KubernetesFacts.SubjectItem;
import io.identivyr.access.kubernetes.RbacRule.Covers;
import io.identivyr.access.kubernetes.RbacWalk.Match;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * As which other ServiceAccounts one could act, by steps of its own one after the other (FR-048, ADR-056): it runs a pod as an
 * account, or impersonates one. Every step is one of {@link io.identivyr.access.kubernetes.potential}, and whether it may be taken is a
 * question to the evaluator of M2-4 about the account that takes it. Nothing here is an access: what each account has is asked of
 * it apart, and whether a step succeeds rests on conditions that nobody observed.
 *
 * <p>One is an account in two ways, and they are not the same. With its token everything the account may do can be done. By
 * impersonation too, but for impersonating somebody else: a request carries one impersonated identity. So the two are reached
 * apart, and an account that was reached by impersonation is examined again when its token is.
 *
 * <p>A step that holds for every account of a namespace is one line, however many there are. The accounts that no binding names are
 * examined together: they can do the same.
 */
public final class KubernetesStepChains {

    public static final String NAME = "kubernetes-rbac-steps";
    public static final String VERSION = "1";
    /** How many steps a chain has at most. What is reached with the last one is not examined, and the answer says so. */
    public static final int MAX_LENGTH = 6;
    /** How many lines and doubts an answer has at most; with one more it is refused, and never cut. */
    public static final int MAX_LINES = 1_000;
    public static final String CREATE_POD_AS = "create-pod-as";
    public static final String IMPERSONATE = "impersonate-service-account";
    /** Ways to another identity that are not looked for, whatever {@link Answer#complete} says. */
    public static final List<String> NOT_SOUGHT = List.of("bind", "escalate", "creation-of-a-workload", "change-of-a-workload", "exec-in-a-running-pod",
            "ephemeral-container-in-a-running-pod", "node-proxy", "token-already-issued", "token-request", "token-in-a-secret",
            "client-certificate-for-another-identity", "impersonation-of-a-user-or-group", "constrained-impersonation", "namespace-not-observed");
    private static final int MAX_NAMED = KubernetesRbacEvaluator.MAX_NAMED;
    private static final int DERIVATION = 20;
    private static final String ACCOUNT = "system:serviceaccount:";
    private static final String GROUP = "Group ";
    private static final String USER = "User ";
    private static final String NOBODY_KNOWS_WHO = "?";

    /** How one is an account. */
    public enum As { TOKEN, IMPERSONATION }

    /**
     * What one more step leads to.
     *
     * @param before the line the step starts from, by its place in the list, or {@code -1}: the subject itself
     * @param by the account that takes the step: the subject, or one of those that the line before leads to
     * @param length how many steps the chain has, this one included; there is no shorter one to the same account in the same way
     * @param account {@code null} for every account of the namespace
     * @param observed how many accounts of the namespace were observed, or whether the one account was
     * @param onlyNamed how many more are known only because a binding names them, or because their state is not known
     * @param gaps why there can be other accounts in the namespace; empty for one account
     * @param enabling from {@code by} to what allows the step
     * @param open what else the step needs, and nobody observed
     */
    public record Line(int before, String by, String step, As as, int length, String namespace, String account, int observed, int onlyNamed,
            Set<Reason> gaps, List<Step> enabling, Set<Condition> open) {
    }

    /**
     * A step that nobody knows whether it can be taken, or whether there is somebody it leads to. No chain goes on from it.
     *
     * @param account {@code null} for some account of the namespace, whichever
     * @param by how many accounts would take it: accounts that no binding names count as one
     */
    public record Doubt(String step, String namespace, String account, int by, Set<Reason> reasons) {
    }

    /**
     * @param observed whether the subject itself is known to exist
     * @param complete whether, on the current evidence, there is no other account that these steps lead to
     * @param why it is not complete; empty if it is
     */
    public record Answer(EntityRef subject, boolean observed, boolean complete, Set<Reason> why, List<Line> lines, List<Doubt> undecided) {
    }

    private final KubernetesRbacEvaluator direct = new KubernetesRbacEvaluator();
    private final int maxLength;
    private final int maxLines;

    public KubernetesStepChains() {
        this(MAX_LENGTH, MAX_LINES);
    }

    KubernetesStepChains(int maxLength, int maxLines) {
        this.maxLength = maxLength;
        this.maxLines = maxLines;
    }

    public static EvaluationProvenance provenance(EvaluationContext context, String source) {
        return EvaluationProvenance.of(context, List.of(source), NAME, VERSION, KubernetesRbacEvaluator.DOMAIN, Map.of());
    }

    /** @throws EvaluationRefusedException if the list is longer than one answer may be */
    public Answer of(String user, KubernetesFacts facts, EvaluationContext context, Work work) {
        KubernetesUser subject = KubernetesUser.of(user);
        if (subject.account().isEmpty()) {
            throw new IllegalArgumentException("only a ServiceAccount can be asked about: the groups of another user are not observed");
        }
        return new Search(subject, facts, KubernetesRbacEvaluator.provenance(context, facts.source(), Optional.empty()), work).run();
    }

    private record Place(String namespace, String name) {

        String user() {
            return ACCOUNT + namespace + ":" + name;
        }
    }

    /** Somebody one can be, and the line that led there. */
    private record State(Place who, As as, int line) {
    }

    /**
     * What the bindings of an account in each partition say about a step; where none says anything only the coverage speaks.
     *
     * @param impersonation the partitions where a rule allows it for every name, or where that is not certain
     * @param named where rules allow it for some names, these names
     */
    private record Grants(Set<String> pods, Set<String> impersonation, Map<String, Set<String>> named) {

        private static boolean in(Set<String> partitions, String namespace) {
            return partitions.contains(KubernetesFacts.CLUSTER) || partitions.contains("namespace:" + namespace);
        }
    }

    private record Target(String step, String namespace, String account) {
    }

    private static final class Open {
        private final Set<Reason> reasons = new TreeSet<>();
        private final Set<String> by = new HashSet<>();
    }

    private final class Search {

        private final KubernetesUser subject;
        private final Place start;
        private final KubernetesFacts facts;
        private final EvaluationProvenance provenance;
        private final Work work;
        private final ServiceAccounts accounts;
        /** The accounts that are known, by namespace. A namespace without any is there too. */
        private final Map<String, Set<String>> known = new TreeMap<>();
        private final Map<String, List<Binding>> bySubject = new HashMap<>();
        private final Map<String, Grants> grants = new HashMap<>();
        private final Map<String, AccessResult> withoutGrant = new HashMap<>();
        /** A name that no rule and no binding has. */
        private final String anyName;

        private final List<Line> lines = new ArrayList<>();
        private final Set<String> reached = new HashSet<>();
        private final Set<String> examined = new HashSet<>();
        private final Map<String, Open> open = new TreeMap<>();
        private final Map<String, Target> targets = new HashMap<>();
        private final Set<Reason> why = new TreeSet<>();
        private List<State> next = new ArrayList<>();

        Search(KubernetesUser subject, KubernetesFacts facts, EvaluationProvenance provenance, Work work) {
            this.subject = subject;
            this.start = new Place(subject.account().orElseThrow().namespace(), subject.account().orElseThrow().name());
            this.facts = facts;
            this.provenance = provenance;
            this.work = work;
            this.accounts = facts.serviceAccounts();
            String free = "any-name";
            for (int i = 1; taken(free); i++) {
                free = "any-name-" + i;
            }
            this.anyName = free;
        }

        private boolean taken(String name) {
            return accounts.impersonable().contains(name) || accounts.users().stream().anyMatch(u -> u.endsWith(":" + name));
        }

        Answer run() {
            try {
                prepare();
                List<State> now = List.of(new State(start, As.TOKEN, -1));
                for (int length = 1; !now.isEmpty(); length++) {
                    // The whole step at once: what is reached with a token examines the impersonated too.
                    List<State> todo = now.stream().sorted(java.util.Comparator.comparing(State::as)).filter(this::fresh).toList();
                    if (length > maxLength) {
                        if (!todo.isEmpty()) {
                            why.add(new Reason("chain-max-length", String.valueOf(maxLength)));
                        }
                        break;
                    }
                    for (State s : todo) {
                        examine(s, length);
                    }
                    now = next;
                    next = new ArrayList<>();
                }
            } catch (Work.ExhaustedException e) {
                why.add(Reason.of("work-limit-reached"));
            }
            List<Doubt> undecided = new ArrayList<>();
            open.forEach((key, o) -> {
                Target t = targets.get(key);
                As as = t.step().equals(CREATE_POD_AS) ? As.TOKEN : As.IMPERSONATION;
                if (!reached(as, t.namespace(), t.account())) {
                    undecided.add(new Doubt(t.step(), t.namespace(), t.account(), o.by.size(), Collections.unmodifiableSet(o.reasons)));
                }
            });
            if (!undecided.isEmpty()) {
                why.add(Reason.of("step-not-decided"));
            }
            bound(lines.size() + undecided.size());
            return new Answer(new EntityRef(facts.source(), KubernetesRequest.USER, subject.name()), facts.observed(subject.account().orElseThrow()),
                    why.isEmpty(), Collections.unmodifiableSet(why), List.copyOf(lines), List.copyOf(undecided));
        }

        private void bound(int size) {
            if (size > maxLines) {
                throw new EvaluationRefusedException("steps-max-lines");
            }
        }

        private void prepare() {
            work.steps(accounts.users().size() + facts.entries().size());
            accounts.namespaces().forEach(n -> known.put(n, new TreeSet<>()));
            accounts.gaps().keySet().forEach(n -> known.putIfAbsent(n, new TreeSet<>()));
            accounts.users().stream().map(u -> u.substring(ACCOUNT.length()).split(":")).forEach(a -> known.computeIfAbsent(a[0], k -> new TreeSet<>()).add(a[1]));
            for (String partition : facts.partitionsWithBindings()) {
                for (Binding b : facts.bindings(partition)) {
                    Set<String> keys = new LinkedHashSet<>();
                    b.subjects().forEach(s -> {
                        work.step();
                        keys.add(key(s));
                    });
                    if (!b.complete()) {
                        keys.add(NOBODY_KNOWS_WHO);
                    }
                    keys.forEach(k -> bySubject.computeIfAbsent(k, x -> new ArrayList<>()).add(b));
                }
            }
        }

        private static String key(SubjectItem s) {
            return s.name() == null ? NOBODY_KNOWS_WHO : switch (s.kind()) {
                case "User" -> USER + s.name();
                case "ServiceAccount" -> USER + new Place(s.namespace(), s.name()).user();
                default -> GROUP + s.name();
            };
        }

        /** Whether anything tells the account from the others of its namespace. */
        private boolean named(Place p) {
            return bySubject.containsKey(USER + p.user());
        }

        /** What the account can do is known under this: the accounts that nothing names can do the same. */
        private String like(Place p) {
            return named(p) ? p.user() : ACCOUNT + p.namespace() + ":";
        }

        private boolean fresh(State s) {
            String like = like(s.who());
            return !examined.contains(As.TOKEN + like) && examined.add(s.as() + like);
        }

        private void examine(State s, int length) {
            Grants g = grants.computeIfAbsent(like(s.who()), k -> grants(s.who()));
            for (String namespace : known.keySet()) {
                work.step();
                if (!reached(As.TOKEN, namespace, null)) {
                    pods(s, g, namespace, length);
                }
                if (s.as() == As.TOKEN && !reached(As.IMPERSONATION, namespace, null)) {
                    impersonation(s, g, namespace, length);
                }
            }
        }

        private void pods(State s, Grants g, String namespace, int length) {
            AccessResult can = may(s.who(), Grants.in(g.pods(), namespace), "create", "pods", namespace, null);
            Set<String> there = known.get(namespace);
            boolean somebody = there.stream().anyMatch(n -> !start.equals(new Place(namespace, n)));
            Set<Reason> gaps = accounts.gaps().getOrDefault(namespace, Set.of());
            if (can.outcome() == Outcome.DENIED || !somebody && gaps.isEmpty()) {
                return;
            }
            if (!(can instanceof Confirmed c)) {
                doubt(CREATE_POD_AS, namespace, null, s.who(), can.reasons());
            } else if (somebody) {
                line(s, c, CREATE_POD_AS, As.TOKEN, length, namespace, null);
            } else {
                doubt(CREATE_POD_AS, namespace, null, s.who(), gaps); // Whether there is anybody to run as.
            }
        }

        private void impersonation(State s, Grants g, String namespace, int length) {
            boolean everybody = Grants.in(g.impersonation(), namespace);
            Set<String> names = new TreeSet<>();
            if (everybody) {
                // Asked without a name: DENIED only if no rule allows it for any name, and CONFIRMED only if one allows it for all.
                AccessResult anybody = may(s.who(), true, "impersonate", "serviceaccounts", namespace, null);
                if (anybody.outcome() == Outcome.DENIED) {
                    return;
                }
                if (anybody instanceof Confirmed c) {
                    line(s, c, IMPERSONATE, As.IMPERSONATION, length, namespace, null);
                    return;
                }
                names.addAll(accounts.impersonable());
            } else {
                names.addAll(g.named().getOrDefault(KubernetesFacts.CLUSTER, Set.of()));
                names.addAll(g.named().getOrDefault("namespace:" + namespace, Set.of()));
                names.retainAll(accounts.impersonable()); // Without those that no account can have.
            }
            AccessResult whoever = may(s.who(), everybody, "impersonate", "serviceaccounts", namespace, anyName);
            if (whoever.outcome() == Outcome.UNKNOWN) {
                doubt(IMPERSONATE, namespace, null, s.who(), whoever.reasons());
            }
            for (String name : names) {
                if (start.equals(new Place(namespace, name)) || reached(As.IMPERSONATION, namespace, name)) {
                    continue;
                }
                AccessResult one = may(s.who(), true, "impersonate", "serviceaccounts", namespace, name);
                if (one instanceof Confirmed c) {
                    line(s, c, IMPERSONATE, As.IMPERSONATION, length, namespace, name);
                } else if (one.outcome() == Outcome.UNKNOWN && !whoever.reasons().containsAll(one.reasons())) {
                    doubt(IMPERSONATE, namespace, name, s.who(), one.reasons());
                }
            }
        }

        private AccessResult may(Place who, boolean granted, String verb, String resource, String namespace, String name) {
            KubernetesRequest q = KubernetesRequest.resource(verb, "", resource, null, namespace, name);
            if (granted) {
                return direct.evaluate(q.askedFor(facts.source(), who.user()), facts, provenance, work);
            }
            // The entries it depends on are the same for every request in this namespace.
            return withoutGrant.computeIfAbsent(namespace, n -> {
                work.steps(facts.entries().size() / 2);
                AccessQuery query = q.askedFor(facts.source(), who.user());
                return AccessResult.noPath(query, direct.layer(), DependencySet.resolve(direct.dependencies(query), facts.entries()), provenance);
            });
        }

        /** One look at all the bindings of the account, so that most questions about it need not be asked. */
        private Grants grants(Place who) {
            Grants out = new Grants(new HashSet<>(), new HashSet<>(), new HashMap<>());
            KubernetesUser user = KubernetesUser.of(who.user());
            Set<Binding> own = Collections.newSetFromMap(new java.util.IdentityHashMap<>());
            own.addAll(bySubject.getOrDefault(NOBODY_KNOWS_WHO, List.of()));
            own.addAll(bySubject.getOrDefault(USER + who.user(), List.of()));
            user.derived().keySet().forEach(g -> own.addAll(bySubject.getOrDefault(GROUP + g, List.of())));
            // Where they are does not matter to a rule, only to a binding.
            KubernetesRequest pods = KubernetesRequest.resource("create", "", "pods", null, "a", null);
            KubernetesRequest impersonation = KubernetesRequest.resource("impersonate", "", "serviceaccounts", null, "a", null);
            for (Binding b : own) {
                new RbacWalk(facts, user, Set.of(), true, work, Integer.MAX_VALUE, new RbacWalk.Found() {

                    @Override
                    public void rule(Binding of, SubjectItem s, Match m, Role role, RuleItem rule, boolean ambiguous) {
                        if (rule.rule().isEmpty() || rule.rule().get().covers(pods) != Covers.NO) {
                            out.pods().add(b.partition());
                        }
                        Covers who = rule.rule().map(r -> r.covers(impersonation)).orElse(Covers.YES);
                        if (who == Covers.NAME_NOT_GIVEN) {
                            out.named().computeIfAbsent(b.partition(), k -> new HashSet<>()).addAll(rule.rule().get().names());
                        } else if (who != Covers.NO) {
                            out.impersonation().add(b.partition());
                        }
                        rule.rule().ifPresent(r -> work.steps(r.size(pods)));
                    }

                    @Override
                    public void open(String code, Evidence about) {
                        out.pods().add(b.partition());
                        out.impersonation().add(b.partition());
                    }
                }).binding(b);
            }
            return out;
        }

        private boolean reached(As as, String namespace, String account) {
            return reached.contains(as + " " + namespace) || account != null && reached.contains(as + " " + namespace + " " + account);
        }

        private void line(State from, Confirmed can, String step, As as, int length, String namespace, String account) {
            work.steps(DERIVATION);
            Set<String> there = account != null ? Set.of(account) : known.get(namespace);
            Set<Place> others = new LinkedHashSet<>();
            there.stream().map(n -> new Place(namespace, n)).filter(p -> !p.equals(start)).forEach(others::add);
            int observed = (int) others.stream().filter(this::observed).count();
            int onlyNamed = account != null ? 0 : others.size() - observed;
            lines.add(new Line(from.line(), from.who().user(), step, as, length, namespace, account, observed, onlyNamed,
                    account != null ? Set.of() : Collections.unmodifiableSet(accounts.gaps().getOrDefault(namespace, Set.of())), can.witness().steps(),
                    conditions(as)));
            bound(lines.size());
            reached.add(as + " " + namespace + (account == null ? "" : " " + account));
            int line = lines.size() - 1;
            if (account != null) {
                next.add(new State(new Place(namespace, account), as, line));
                return;
            }
            others.stream().filter(this::named).forEach(p -> next.add(new State(p, as, line)));
            // One of those that nothing tells apart. To impersonate one it need not exist; to run as one it must.
            List<Place> alike = others.stream().filter(p -> !named(p)).toList();
            Place one = as == As.IMPERSONATION ? new Place(namespace, anyName)
                    : alike.stream().filter(this::observed).findFirst().orElse(alike.isEmpty() ? null : alike.getFirst());
            if (one != null) {
                next.add(new State(one, as, line));
            }
        }

        private boolean observed(Place p) {
            return facts.observed(new KubernetesUser.ServiceAccount(p.namespace(), p.name()));
        }

        private static Set<Condition> conditions(As as) {
            return as == As.TOKEN ? Set.of(new Condition(Reason.of("pod-admitted")), new Condition(Reason.of("pod-runs")),
                    new Condition(Reason.of("service-account-exists"))) : Set.of(new Condition(Reason.of("requested-groups-impersonable")));
        }

        private void doubt(String step, String namespace, String account, Place by, Set<Reason> reasons) {
            String key = step + " " + namespace + " " + (account == null ? "" : account);
            targets.putIfAbsent(key, new Target(step, namespace, account));
            Open o = open.computeIfAbsent(key, k -> new Open());
            o.by.add(like(by));
            for (Reason r : reasons) {
                work.step();
                if (!o.reasons.contains(r)) {
                    o.reasons.add(o.reasons.size() < MAX_NAMED ? r : Reason.of("more-reasons"));
                }
            }
        }
    }
}
