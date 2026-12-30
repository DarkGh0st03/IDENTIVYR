package io.identivyr.access.kubernetes;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.kubernetes.GoldenCases.Answer;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Case;
import io.identivyr.access.kubernetes.GoldenCases.Kind;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Request;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import io.identivyr.access.kubernetes.potential.KubernetesPotentialEvaluator;
import io.identivyr.observation.projection.Projection.EntryResult;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Laboratory tooling of M2-5, not a test and not product code: the evaluator as a process, for the differential harness
 * ({@code k8s_differential.py}). Lines in, lines out, tab-separated as in the golden files. {@code clear}, then the state
 * ({@code namespace}, {@code account}, {@code role}, {@code rule}, {@code binding}), then {@code ask}: one line each back.
 *
 * <p>With the name of a {@link MatchingRules.Mistake} as argument it answers with those wrong rules instead: the harness
 * has to find out. With {@code NONE} it answers with the same rules and no mistake: the harness must then find nothing,
 * otherwise what it finds with a mistake does not show that the mistake was seen. With {@code potential} the evaluator of M2-10
 * answers, for {@code k8s_potential_steps.py}: the outcome, the step, the account it leads to and the reasons.
 * {@code reach} asks what an account reaches (FR-049), and {@code chains}, with {@code potential}, as whom it could act step by step (FR-048).
 */
final class DifferentialAdapter {

    /** Empty: the evaluator. Otherwise the plain rules, with one mistake or none. */
    private final Optional<List<MatchingRules.Mistake>> plain;
    private final boolean potential;
    private final List<String> namespaces = new ArrayList<>();
    private final List<String[]> accounts = new ArrayList<>();
    private final List<Role> roles = new ArrayList<>();
    private final List<Rule> rules = new ArrayList<>();
    private final List<Binding> bindings = new ArrayList<>();
    private KubernetesFacts facts;

    private DifferentialAdapter(Optional<List<MatchingRules.Mistake>> plain, boolean potential) {
        this.plain = plain;
        this.potential = potential;
    }

    public static void main(String[] args) throws IOException {
        boolean potential = args.length > 0 && args[0].equals("potential");
        DifferentialAdapter adapter = new DifferentialAdapter(args.length == 0 || potential ? Optional.empty()
                : Optional.of(args[0].equals("NONE") ? List.of() : List.of(MatchingRules.Mistake.valueOf(args[0]))), potential);
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        for (String line = in.readLine(); line != null; line = in.readLine()) {
            String[] f = line.split("\t", -1);
            if (f[0].equals("ask")) {
                out.println(adapter.ask(f));
            } else if (f[0].equals("reach")) {
                out.println(adapter.reach(f[1], one(f[2])));
            } else if (f[0].equals("chains")) {
                out.println(adapter.chains(f[1]));
            } else {
                adapter.state(f);
            }
        }
    }

    private void state(String[] f) {
        facts = null;
        switch (f[0]) {
            case "clear" -> List.of(namespaces, accounts, roles, rules, bindings).forEach(List::clear);
            case "namespace" -> namespaces.add(f[1]);
            case "account" -> accounts.add(f);
            case "role" -> roles.add(new Role(f[1], one(f[2]), f[3]));
            case "rule" -> rules.add(new Rule(new Role(f[1], one(f[2]), f[3]), many(f[4]), many(f[5]), many(f[6]), GoldenCases.names(f[7]), many(f[8])));
            case "binding" -> bindings.add(new Binding(f[1], one(f[2]), f[3], f[4], f[5], f[6], one(f[7]), f[8]));
            default -> throw new IllegalArgumentException(f[0]);
        }
    }

    /** {@code ask user groups verb api_group resource subresource namespace name url}; groups {@code ?} is "not declared". */
    private String ask(String[] f) {
        boolean known = !f[2].equals("?");
        Set<String> groups = known ? many(f[2]) : Set.of();
        Request q = new Request(f[3], one(f[4]), one(f[5]), one(f[6]), one(f[7]), one(f[8]), one(f[9]));
        KubernetesRequest asked;
        try {
            asked = KubernetesRbacEvaluatorTest.request(q);
        } catch (IllegalArgumentException e) {
            return "REFUSED\t-\t-\t-"; // also with a mistake: the mistakes are in the rules, not in what a request is
        }
        if (plain.isPresent()) {
            KubernetesUser user = KubernetesUser.of(f[1]);
            groups = Stream.concat(groups.stream(), user.derived().keySet().stream()).collect(Collectors.toSet());
            known |= user.allGroupsDerived();
            Answer a = new MatchingRules(new Rbac(roles, rules, bindings), plain.get().toArray(MatchingRules.Mistake[]::new)).answer(new Case("x", Kind.IN_DOMAIN, Answer.UNKNOWN, false,
                    known, f[1], groups, q, ""));
            // Two things that these rules do not know, whatever the mistake: what was not observed, and why they do not decide.
            if (a == Answer.DENIED && q.namespace() != null && !namespaces.contains(q.namespace())) {
                a = Answer.UNKNOWN;
            }
            return a + "\t-\t-\t" + (a != Answer.UNKNOWN || q.url() != null ? "-"
                    : q.name() == null ? "request-name-not-given" : asked.nameNotKnownWhenAuthorized() ? "name-not-known-when-authorized" : "-");
        }
        load();
        if (potential) {
            AccessResult r = KubernetesPotentialPropertiesTest.ask(new KubernetesPotentialEvaluator(), facts, f[1], known ? Optional.of(groups) : Optional.empty(), asked);
            String step = r instanceof Potential p ? p.enabling().steps().stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH)
                    .map(s -> s.name() + "\t" + s.to().nativeId()).collect(Collectors.joining()) : "-\t-";
            return r.outcome() + "\t" + step + "\t" + r.reasons().stream().map(Reason::code).distinct().collect(Collectors.joining(","));
        }
        AccessResult r = RbacWorld.ask(facts, f[1], known ? Optional.of(groups) : Optional.empty(), asked);
        return r.outcome() + "\t" + r.currency().map(Enum::name).orElse("-") + "\t" + r.definitive() + "\t"
                + r.reasons().stream().map(Reason::code).distinct().collect(Collectors.joining(","));
    }

    /** {@code reach user namespace}, for {@code k8s_reach.py}: why it is not complete, rules without effect, then for each line the outcome and the five lists. */
    private String reach(String user, String within) {
        load();
        KubernetesReach.Answer a = new KubernetesReach().of(user, within, facts, Work.unlimited());
        return Stream.concat(Stream.of(a.why().stream().map(Reason::code).distinct().collect(Collectors.joining(",")), String.valueOf(a.withoutEffect().rules())), a.lines().stream().flatMap(l -> {
            KubernetesReach.Written w = l.written();
            return Stream.concat(Stream.of(l.confirmed() ? "CONFIRMED" : "UNKNOWN"),
                    Stream.of(w.verbs(), w.apiGroups(), w.resources(), w.names(), w.urls()).map(JsonStrings::write));
        })).collect(Collectors.joining("\t"));
    }

    /** {@code chains user}, for {@code k8s_step_chains.py}: why it is not complete, how many steps are not decided, then eight fields for each line. */
    private String chains(String user) {
        load();
        KubernetesStepChains.Answer a = new KubernetesStepChains().of(user, facts, RbacWorld.CONTEXT, Work.unlimited());
        return Stream.concat(Stream.of(a.why().stream().map(Reason::code).distinct().collect(Collectors.joining(",")), String.valueOf(a.undecided().size())),
                a.lines().stream().flatMap(l -> Stream.of(String.valueOf(l.before()), l.by(), l.step(), l.as().name(), String.valueOf(l.length()), l.namespace(),
                        l.account() == null ? "-" : l.account(), String.valueOf(l.observed())))).collect(Collectors.joining("\t"));
    }

    private void load() {
        if (facts == null) {
            RbacWorld world = new RbacWorld(new Rbac(List.copyOf(roles), List.copyOf(rules), List.copyOf(bindings)), namespaces.toArray(String[]::new));
            accounts.forEach(a -> world.account(a[1], a[2]));
            facts = (potential ? world.accounts(EntryResult.COMPLETE_ELIGIBLE, namespaces.toArray(String[]::new)) : world).facts();
        }
    }

    private static String one(String field) {
        return field.equals("-") ? null : field;
    }

    private static Set<String> many(String field) {
        return field.equals("-") ? Set.of() : Set.of(field.split(","));
    }
}
