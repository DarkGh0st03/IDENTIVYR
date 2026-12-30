package io.identivyr.access.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Currency;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.kubernetes.GoldenCases.Answer;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Case;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Request;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.KubernetesReach.Line;
import io.identivyr.access.kubernetes.KubernetesReach.Part;
import io.identivyr.access.kubernetes.KubernetesReach.Target;
import io.identivyr.observation.projection.Projection.EntryResult;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The list of what an account reaches says the same as the forward question, in the four directions that
 * the criteria fixed before the code, over generated clusters. Which requests a line covers is judged by
 * {@link MatchingRules}, which is older than both and shares nothing with them, and by the way a reader reads the lists here.
 */
class KubernetesReachPropertiesTest {

    static final long SEED = Long.getLong("identivyr.access.properties.seed", 20261224L);
    private static final int CLUSTERS = Integer.getInteger("identivyr.access.reach.clusters", 240);
    private static final String ACCOUNT = "system:serviceaccount:a:s0";
    private static final String RBAC = "rbac.authorization.k8s.io";
    /** Of the resources asked for here, those of the whole cluster; {@code namespaces} is one for its collection. */
    private static final Set<String> OF_THE_CLUSTER = Set.of("nodes", "clusterroles", "signers", "namespaces");
    private static final Set<String> CUSTOM = Set.of("widgets", "gadgets");
    /** Reasons that come from the question and not from the cluster. */
    private static final Set<String> OF_THE_QUESTION = Set.of("request-name-not-given", "name-not-known-when-authorized", "resource-scope-not-observed");

    private final Map<String, Integer> seen = new TreeMap<>();
    private final List<String> violations = new ArrayList<>();

    @Test
    @DisplayName("The four directions hold on every generated cluster")
    void fourDirections() throws IOException {
        Random r = new Random(SEED);
        List<Request> pool = pool();
        for (int i = 0; i < CLUSTERS; i++) {
            KubernetesFacts facts = world(r, i % 4).facts();
            for (String within : List.of("a", "b")) {
                KubernetesReach.Answer answer = new KubernetesReach().of(ACCOUNT, within, facts, Work.unlimited());
                count(answer.complete(), "complete answers");
                count(!answer.complete(), "answers not complete");
                check(facts, answer, within, pool);
            }
        }
        Files.writeString(Path.of("target", "kubernetes-reach.md"), "# What an account reaches, against the forward question\n\nSeed " + SEED + ", "
                + CLUSTERS + " clusters, " + pool.size() + " requests.\n\n| What | How many |\n| --- | --- |\n"
                + seen.entrySet().stream().map(e -> "| " + e.getKey() + " | " + e.getValue() + " |\n").collect(Collectors.joining())
                + "\nViolations: " + violations.size() + "\n");
        assertThat(violations).as("seed " + SEED).isEmpty();
        assertThat(seen.keySet()).as("what must occur, or a direction proves nothing").contains("complete answers", "answers not complete",
                "1: requests a confirmed line gives", "2: confirmed requests", "3: requests of a part not granted", "3: requests of an undecided part",
                "4: open requests, complete answer", "4: open requests, answer not complete", "contemporary requests",
                "part another-namespace", "part collection-request-has-no-name", "part name-not-known-when-authorized", "part not-a-request",
                "part request-name-not-given", "part resource-of-the-whole-cluster", "part resource-scope-not-observed", "without effect: url-through-a-role-binding",
                "unknown lines", "rules without effect");
    }

    private void count(boolean when, String what) {
        if (when) {
            seen.merge(what, 1, Integer::sum);
        }
    }

    private void violation(String direction, Object... about) {
        if (violations.size() < 20) {
            violations.add(direction + " " + List.of(about));
        }
    }

    private void check(KubernetesFacts facts, KubernetesReach.Answer answer, String within, List<Request> pool) {
        count(answer.withoutEffect().rules() > 0, "rules without effect");
        answer.withoutEffect().reasons().keySet().forEach(code -> count(true, "without effect: " + code));
        List<Alone> alone = answer.lines().stream().map(Alone::new).toList();
        for (Alone a : alone) {
            count(!a.line.confirmed(), "unknown lines");
            Stream.of(a.line.notGranted(), a.line.undecided(), a.line.uncertain()).flatMap(List::stream).forEach(p -> count(true, "part " + p.reason()));
        }
        for (Request q : pool) {
            if (q.namespace() != null && !q.namespace().equals(within)) {
                continue; // The other namespace is another question.
            }
            AccessResult forward = RbacWorld.ask(facts, ACCOUNT, Optional.empty(), KubernetesRbacEvaluatorTest.request(q));
            Set<Currency> given = new TreeSet<>();
            // A rule of which nothing is left has no line; that there is one, and why it gives nothing, is said.
            boolean shown = q.name() != null && q.verb().equals("deletecollection")
                    && answer.withoutEffect().reasons().containsKey("collection-request-has-no-name");
            for (Alone a : alone) {
                Answer judged = a.judge(q);
                if (a.line.confirmed() && judged == Answer.CONFIRMED) {
                    given.add(a.currencyFor(q));
                }
                shown |= judged != Answer.DENIED && !a.line.confirmed() || judged == Answer.UNKNOWN && a.shows(q);
                if (a.line.confirmed() && a.reads(q)) {
                    count(true, "1: requests a confirmed line gives");
                    if (forward.outcome() != Outcome.CONFIRMED) {
                        violation("1: a line gives what the question does not confirm:", q, a.line, forward.reasons());
                    }
                }
            }
            switch (forward.outcome()) {
                case CONFIRMED -> {
                    count(true, "2: confirmed requests");
                    Currency c = ((Confirmed) forward).currency().orElseThrow();
                    count(c == Currency.CONTEMPORARY, "contemporary requests");
                    if (given.isEmpty()) {
                        violation("2: a confirmed request without a line:", q);
                    } else if (given.iterator().next() != c) {
                        violation("2: another currency:", q, c, given);
                    }
                }
                case UNKNOWN -> {
                    count(true, "4: open requests, " + (answer.complete() ? "complete answer" : "answer not complete"));
                    Set<String> said = Stream.concat(answer.why().stream(), answer.lines().stream().flatMap(l -> l.reasons().stream())).map(Reason::code)
                            .collect(Collectors.toSet());
                    boolean ofTheQuestion = CUSTOM.contains(String.valueOf(q.resource())) && q.namespace() == null;
                    for (Reason why : forward.reasons()) {
                        if (OF_THE_QUESTION.contains(why.code()) ? !shown && !ofTheQuestion : !said.contains(why.code())) {
                            violation("4: nothing shows why the request is open:", why, q);
                        }
                    }
                }
                default -> {
                    if (!given.isEmpty()) {
                        violation("1: a denied request with a line:", q);
                    }
                }
            }
        }
        alone.forEach(a -> a.parts(pool));
    }

    /** One line, and a cluster that holds nothing but what the line says: its binding, its role and its rule. */
    private final class Alone {

        private final Line line;
        private final MatchingRules rules;
        private final KubernetesFacts facts;

        Alone(Line line) {
            this.line = line;
            boolean cluster = line.namespace() == null;
            Role role = new Role("ClusterRole", null, "r");
            Rbac only = new Rbac(List.of(role), List.of(new Rule(role, Set.copyOf(line.written().verbs()),
                    line.written().apiGroups().stream().map(g -> g.isEmpty() ? "core" : g).collect(Collectors.toSet()),
                    Set.copyOf(line.written().resources()), Set.copyOf(line.written().names()), Set.copyOf(line.written().urls()))),
                    List.of(new Binding(cluster ? "ClusterRoleBinding" : "RoleBinding", line.namespace(), "b", "ClusterRole", "r", "User", null, ACCOUNT)));
            this.rules = new MatchingRules(only);
            this.facts = new RbacWorld(only, "a", "b").facts();
        }

        Answer judge(Request q) {
            return rules.answer(new Case("generated", GoldenCases.Kind.IN_DOMAIN, Answer.UNKNOWN, false, true, ACCOUNT, Set.of(), q, "generated"));
        }

        Outcome ask(Request q) {
            return RbacWorld.ask(facts, ACCOUNT, Optional.empty(), KubernetesRbacEvaluatorTest.request(q)).outcome();
        }

        /** How somebody reads the line: the lists as they are written, without the parts that it takes away. */
        boolean reads(Request q) {
            if (line.namespace() != null && (q.url() != null || !line.namespace().equals(q.namespace()))) {
                return false;
            }
            Request known = q;
            return written(line.written().verbs(), q.verb()) && (q.url() != null ? line.written().urls().stream().anyMatch(u -> path(u, known.url()))
                    : written(line.written().apiGroups(), group(q)) && line.written().resources().stream().anyMatch(x -> names(x, known))
                            && (line.written().names().isEmpty() || line.written().names().contains(String.valueOf(q.name()))))
                    && !takenAway(line.notGranted(), q) && !takenAway(line.undecided(), q);
        }

        /** What of a confirmed line tells that this request is open. */
        boolean shows(Request q) {
            return q.name() == null ? !line.written().names().isEmpty() : takenAway(line.undecided(), q)
                    || q.verb().equals("deletecollection") && takenAway(line.notGranted(), q)
                    // The rule holds for a request that does not tell the name: the empty name, as it is written, says so.
                    || Set.of("create", "escalate", "deletecollection").contains(q.verb()) && line.written().names().contains("");
        }

        private boolean takenAway(List<Part> parts, Request q) {
            return parts.stream().anyMatch(p -> speaks(p, q));
        }

        /** Where only the unknown scope of a resource makes the line uncertain, the rest of it is not. */
        Currency currencyFor(Request q) {
            Set<String> own = line.uncertain().stream().map(Part::reason).collect(Collectors.toSet());
            boolean onlyThose = line.reasons().stream().allMatch(x -> own.contains(x.code()));
            return line.currency() == Currency.CONTEMPORARY || onlyThose && !CUSTOM.contains(String.valueOf(q.resource())) ? Currency.CONTEMPORARY
                    : Currency.UNCERTAIN;
        }

        void parts(List<Request> pool) {
            for (Part p : line.notGranted()) {
                // Without a namespace a request for a resource of unknown scope is open for everybody.
                pool.stream().filter(q -> speaks(p, q) && !(CUSTOM.contains(String.valueOf(q.resource())) && q.namespace() == null)).forEach(q -> {
                    count(true, "3: requests of a part not granted");
                    Request asked = p.reason().equals("collection-request-has-no-name")
                            ? new Request(q.verb(), q.apiGroup(), q.resource(), q.subresource(), q.namespace(), null, null) : q;
                    if (ask(asked) != Outcome.DENIED) {
                        violation("3: not denied:", p, asked, line);
                    }
                });
            }
            for (Part p : line.undecided()) {
                pool.stream().filter(q -> speaks(p, q) && (line.namespace() == null || line.namespace().equals(q.namespace()))).forEach(q -> {
                    count(true, "3: requests of an undecided part");
                    if (ask(q) != Outcome.UNKNOWN) {
                        violation("3: not undecided:", p, q, line);
                    }
                });
            }
        }
    }

    private static boolean speaks(Part p, Request q) {
        if (!written(p.verbs(), q.verb())) {
            return false;
        }
        if (q.url() != null) {
            return p.urls().contains(q.url());
        }
        boolean cluster = p.reason().equals("resource-of-the-whole-cluster");
        return p.resources().stream().anyMatch(t -> (t.apiGroup().equals("*") || t.apiGroup().equals(group(q)))
                        && (cluster || q.subresource() == null || !t.resource().equals("*")) && names(t.resource(), q))
                && (!cluster || OF_THE_CLUSTER.contains(q.resource()) && !(q.resource().equals("namespaces") && q.namespace() != null))
                && (p.names().isEmpty() || p.names().contains(String.valueOf(q.name())));
    }

    private static String group(Request q) {
        return q.apiGroup().equals("core") ? "" : q.apiGroup();
    }

    private static boolean written(Collection<String> list, String value) {
        return list.contains("*") || list.contains(value);
    }

    private static boolean names(String written, Request q) {
        return written.equals("*") || written.equals(q.subresource() == null ? q.resource() : q.resource() + "/" + q.subresource())
                || q.subresource() != null && written.equals("*/" + q.subresource());
    }

    private static boolean path(String written, String url) {
        return written.endsWith("*") ? url.startsWith(written.substring(0, written.length() - 1)) : written.equals(url);
    }

    /** Every request that is one, over a small vocabulary that has each kind of resource, name and path. */
    private static List<Request> pool() {
        Set<Request> out = new LinkedHashSet<>();
        for (String verb : List.of("get", "list", "watch", "create", "update", "delete", "deletecollection", "bind", "escalate", "impersonate")) {
            for (Target t : List.of(new Target("core", "pods"), new Target("core", "pods/log"), new Target("core", "secrets"), new Target("core", "nodes"),
                    new Target("core", "namespaces"), new Target("core", "serviceaccounts"), new Target("apps", "deployments"), new Target(RBAC, "roles"),
                    new Target(RBAC, "clusterroles"), new Target("certificates.k8s.io", "signers"), new Target("example.com", "widgets"),
                    new Target("example.com", "widgets/log"), new Target("apps", "gadgets"))) {
                for (String ns : new String[] {null, "a", "b"}) {
                    for (String name : new String[] {null, "n", "m", "a", "b", "example.com/x"}) {
                        String[] r = t.resource().split("/");
                        Request q = new Request(verb, t.apiGroup(), r[0], r.length == 1 ? null : r[1], ns, name, null);
                        if ((Set.of("bind", "escalate").contains(verb) && !t.apiGroup().equals(RBAC))) {
                            continue; // The server makes these checks for roles only.
                        }
                        try {
                            KubernetesRbacEvaluatorTest.request(q);
                            out.add(q);
                        } catch (IllegalArgumentException e) {
                            // No such request.
                        }
                    }
                }
            }
        }
        for (String url : List.of("/x", "/x/", "/x/y", "/y", "/")) {
            out.add(new Request("get", null, null, null, null, null, url));
            out.add(new Request("post", null, null, null, null, null, url));
        }
        return List.copyOf(out);
    }

    // --- Clusters ------------------------------------------------------------------------------------------------------------------------

    /** @param kind 0: all known, in one reading; 1: all known; 2: states that are uncertain or unknown, and lists cut short; 3: also damaged facts */
    private static RbacWorld world(Random r, int kind) {
        Rbac truth = cluster(r);
        RbacWorld w = kind < 2 ? new RbacWorld(truth, "a", "b") : KubernetesPropertiesTest.observe(r, truth, .2, .3, .2, .06).world();
        if (r.nextInt(3) > 0) {
            w.account("a", "s0");
        }
        if (kind == 0) {
            List.copyOf(w.coverage.keySet()).forEach(k -> w.cover(k, EntryResult.COMPLETE_ELIGIBLE, "one"));
        }
        if (kind == 3) {
            damage(r, w);
        }
        return w;
    }

    private static void damage(Random r, RbacWorld w) {
        for (String key : List.copyOf(w.objects.keySet())) {
            int what = r.nextInt(40);
            if (what == 0 && !key.startsWith("k8s.service-account ")) {
                String fact = key.startsWith("k8s.policy-rule ") ? "verbs" : key.contains("role-binding ") ? "role_ref_name" : "name";
                w.change(key, f -> {
                    f.remove(fact);
                    return f;
                });
            } else if (what == 1) {
                w.change(key, f -> {
                    f.replace("rule_count", "9");
                    f.replace("subject_count", "9");
                    return f;
                });
            } else if (what == 2 && key.contains("role ")) {
                w.change(key, f -> {
                    f.replace("name", "r1", "r0");
                    return f;
                });
            }
        }
    }

    private static Rbac cluster(Random r) {
        List<Role> roles = new ArrayList<>();
        Set<Rule> rules = new LinkedHashSet<>();
        for (String name : List.of("r0", "r1", "r2")) {
            for (String ns : new String[] {null, "a", "b"}) {
                if (r.nextInt(5) > 0) {
                    Role role = new Role(ns == null ? "ClusterRole" : "Role", ns, name);
                    roles.add(role);
                    for (int i = 1 + r.nextInt(3); i > 0; i--) {
                        rules.add(rule(r, role));
                    }
                }
            }
        }
        List<Binding> bindings = new ArrayList<>();
        for (int i = r.nextInt(6); i >= 0; i--) {
            String ns = KubernetesPropertiesTest.pick(r, List.of("", "a", "b"));
            boolean cluster = ns.isEmpty();
            for (int s = r.nextInt(4) == 0 ? 2 : 1; s > 0; s--) {
                String[] who = KubernetesPropertiesTest.pick(r, List.of(new String[] {"ServiceAccount", "a", "s0"}, new String[] {"ServiceAccount", "a", "s0"},
                        new String[] {"User", null, ACCOUNT}, new String[] {"ServiceAccount", "b", "s0"}, new String[] {"User", null, "s0"},
                        new String[] {"Group", null, "system:serviceaccounts:a"}, new String[] {"Group", null, "system:serviceaccounts:b"},
                        new String[] {"Group", null, "system:authenticated"}, new String[] {"Group", null, "g0"}));
                Binding b = new Binding(cluster ? "ClusterRoleBinding" : "RoleBinding", cluster ? null : ns, "b" + i, cluster || i % 2 == 0 ? "ClusterRole"
                        : "Role", "r" + i % 3, who[0], who[1], who[2]);
                if (bindings.stream().noneMatch(x -> x.equals(b) || x.name().equals(b.name()) && !Objects.equals(x.namespace(), b.namespace()))) {
                    bindings.add(b);
                }
            }
        }
        return new Rbac(roles, List.copyOf(rules), bindings);
    }

    private static Rule rule(Random r, Role role) {
        if (r.nextInt(8) == 0 && role.namespace() == null) {
            return new Rule(role, KubernetesPropertiesTest.some(r, "get", "post", "GET", "*"), Set.of(), Set.of(), Set.of(), KubernetesPropertiesTest.some(r, "/x", "/x/*", "*", "/y"));
        }
        return new Rule(role, KubernetesPropertiesTest.some(r, "get", "list", "watch", "create", "deletecollection", "bind", "escalate", "impersonate", "*"),
                KubernetesPropertiesTest.some(r, "core", "apps", RBAC, "certificates.k8s.io", "example.com", "*"),
                KubernetesPropertiesTest.some(r, "pods", "pods/log", "pods/*", "secrets", "nodes", "namespaces", "roles", "clusterroles", "signers", "widgets", "gadgets", "*/log", "*"),
                r.nextInt(2) == 0 ? Set.of() : KubernetesPropertiesTest.some(r, "n", "", "a", "b", "example.com/x", "example.com/*", "*"), Set.of());
    }
}
