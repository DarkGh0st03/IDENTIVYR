package io.identivyr.access.directory;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Confirmed;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.Reason;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Generated directories with the semantics the generic kit does not have: group scopes and their nesting rules, distribution
 * groups, primary groups, foreign principals, subtrees that were read, failed or were never covered. Each observation is
 * taken from a directory that the evaluator does not see. The oracle is a closure over a boolean matrix; it shares no code
 * with the evaluator. {@code -Didentivyr.access.properties.seed} gives other directories.
 */
class GeneratedDirectoriesTest {

    static final long SEED = Long.getLong("identivyr.access.properties.seed", 20261223L);
    private static final Map<String, String> REPORT = new TreeMap<>();

    record Group(String subtree, String scope, boolean security) {
    }

    record Account(String type, String subtree, String primary) {
    }

    record Link(String member, String group) {
    }

    /** {@code foreign} are the groups that contain a foreign principal or a contact. */
    record Directory(TreeMap<String, Group> groups, TreeMap<String, Account> accounts, Set<Link> members, Set<String> foreign) {

        String type(String name) {
            return groups.containsKey(name) ? "ad.group" : accounts.get(name).type();
        }

        List<String> principals() {
            List<String> out = new ArrayList<>(accounts.keySet());
            out.addAll(groups.keySet());
            return out;
        }

        Set<Link> truth() {
            Map<String, String> primary = new TreeMap<>();
            accounts.forEach((a, x) -> primary.put(a, x.primary()));
            return closure(principals(), members, primary);
        }
    }

    static Set<Link> closure(List<String> nodes, Set<Link> members, Map<String, String> primary) {
        Map<String, Integer> at = new TreeMap<>();
        nodes.forEach(n -> at.put(n, at.size()));
        int n = nodes.size();
        boolean[][] in = new boolean[n][n];
        members.forEach(l -> in[at.get(l.member())][at.get(l.group())] = true);
        primary.forEach((a, g) -> in[at.get(a)][at.get(g)] = true);
        for (int k = 0; k < n; k++) {
            for (int i = 0; i < n; i++) {
                if (in[i][k]) {
                    for (int j = 0; j < n; j++) {
                        in[i][j] |= in[k][j];
                    }
                }
            }
        }
        Set<Link> out = new HashSet<>();
        for (int i = 0; i < n; i++) {
            for (int j = 0; j < n; j++) {
                if (in[i][j]) {
                    out.add(new Link(nodes.get(i), nodes.get(j)));
                }
            }
        }
        return out;
    }

    // --- Generators ---------------------------------------------------------------------------------------

    private static <T> T pick(Random r, List<T> from) {
        return from.get(r.nextInt(from.size()));
    }

    /** What the server accepts: global takes global, universal takes global and universal, domain-local takes all. */
    static boolean accepts(Group container, Group member) {
        return container.scope().equals("domain-local") || member.scope().equals("global")
                || container.scope().equals("universal") && member.scope().equals("universal");
    }

    /** Any group can be a primary group: its scope and kind can change afterwards. */
    static Directory directory(Random r, int groups, int accounts, int nesting, int subtrees, double foreign) {
        TreeMap<String, Group> g = new TreeMap<>();
        for (int i = 0; i < groups; i++) {
            g.put("g%02d".formatted(i), new Group("ou=" + r.nextInt(subtrees), i == 0 ? "global" : pick(r, List.of("global", "universal", "domain-local")),
                    i == 0 || r.nextInt(5) > 0));
        }
        List<String> names = List.copyOf(g.keySet());
        Set<Link> members = new HashSet<>();
        for (int i = 0; i < nesting; i++) {
            String a = pick(r, names);
            String b = pick(r, names);
            if (!a.equals(b) && accepts(g.get(b), g.get(a))) {
                members.add(new Link(a, b));
            }
        }
        TreeMap<String, Account> acc = new TreeMap<>();
        for (int i = 0; i < accounts; i++) {
            String name = "u%02d".formatted(i);
            String primary = r.nextInt(3) > 0 ? "g00" : pick(r, names);
            acc.put(name, new Account(i % 5 == 4 ? "ad.computer" : "ad.user", "ou=" + r.nextInt(subtrees), primary));
            for (int k = r.nextInt(3); k > 0; k--) {
                String group = pick(r, names);
                if (!group.equals(primary)) {
                    members.add(new Link(name, group));
                }
            }
        }
        Set<String> foreigners = new TreeSet<>();
        names.stream().filter(x -> g.get(x).scope().equals("domain-local") && r.nextDouble() < foreign).forEach(foreigners::add);
        return new Directory(g, acc, members, foreigners);
    }

    record Loss(double partial, double failed, double uncovered, double fuzzy, double items) {
        static final Loss NONE = new Loss(0, 0, 0, 0, 0);
        static final Loss USUAL = new Loss(.12, .08, .2, .1, .04);
    }

    /**
     * What the connector and the projection could have said about the directory.
     *
     * @param wholeRun as the store decides today: one incomplete entry makes every entry of the run not eligible for an
     *                 absence. Without it each entry counts for itself, as ADR-044 §2.1 allows
     */
    static DirectoryWorld observe(Random r, Directory d, int subtrees, Loss l, boolean wholeRun) {
        Map<String, String> states = new TreeMap<>();
        for (int i = 0; i < subtrees; i++) {
            double x = r.nextDouble();
            states.put("ou=" + i, x < l.partial() ? "PARTIAL" : (x -= l.partial()) < l.failed() ? "FAILED"
                    : x - l.failed() < l.uncovered() ? "NOT_COVERED" : "COMPLETE");
            if (states.get("ou=" + i).equals("FAILED") && r.nextBoolean()) {
                // The groups were read, the member lists were not.
                states.put("ou=" + i, "LISTS_FAILED");
            }
        }
        d.foreign().forEach(g -> states.computeIfPresent(d.groups().get(g).subtree(), (k, s) -> s.equals("COMPLETE") ? "FOREIGN" : s));
        boolean fuzzy = r.nextDouble() < l.fuzzy();
        Set<String> withoutObject = new TreeSet<>();
        d.groups().keySet().stream().filter(g -> r.nextDouble() < l.items()).forEach(withoutObject::add);
        boolean incomplete = states.values().stream().anyMatch(s -> !s.equals("COMPLETE") && !s.equals("NOT_COVERED"))
                || withoutObject.stream().anyMatch(g -> read(states, d.groups().get(g).subtree()));
        EntryResult complete = fuzzy || wholeRun && incomplete ? EntryResult.COMPLETE_NOT_ELIGIBLE : EntryResult.COMPLETE_ELIGIBLE;
        DirectoryWorld w = new DirectoryWorld();
        states.forEach((ou, s) -> {
            switch (s) {
                case "NOT_COVERED" -> { }
                case "FAILED" -> w.cover(ou, EntryResult.FAILED);
                case "COMPLETE" -> w.cover(ou, complete);
                case "LISTS_FAILED" -> w.cover(ou, complete).memberLists(ou, EntryResult.FAILED);
                default -> w.cover(ou, complete).memberLists(ou, EntryResult.PARTIAL);
            }
        });
        d.groups().forEach((name, g) -> {
            if (read(states, g.subtree())) {
                if (withoutObject.contains(name)) {
                    // A rejected record: the entry of the objects is partial, and nobody read the member list.
                    w.cover(DirectoryWorld.entry(g.subtree(), "ad.group"), EntryResult.PARTIAL);
                } else {
                    w.group(name, g.subtree(), g.scope(), g.security());
                    if (r.nextDouble() < l.items() / 2) {
                        w.state("ad.group " + name, Applicability.UNKNOWN);
                    }
                }
            }
        });
        for (Link m : d.members().stream().sorted(java.util.Comparator.comparing(Link::member).thenComparing(Link::group)).toList()) {
            String ou = d.groups().get(m.group()).subtree();
            double hidden = states.get(ou).equals("PARTIAL") ? .4 : fuzzy ? .1 : 0;
            if (read(states, ou) && !states.get(ou).equals("LISTS_FAILED") && !withoutObject.contains(m.group()) && r.nextDouble() >= hidden) {
                w.member(d.type(m.member()), m.member(), m.group(), ou, state(r, l, fuzzy));
            }
        }
        d.accounts().forEach((name, a) -> {
            if (read(states, a.subtree())) {
                w.account(a.type(), name, a.subtree());
                // An unreadable attribute leaves no trace but its absence.
                if (r.nextDouble() >= l.items()) {
                    w.primary(a.type(), name, a.primary(), a.subtree(), state(r, l, fuzzy));
                }
            }
        });
        // What was true once and is not known now.
        for (int i = 0; l.items() > 0 && i < 2; i++) {
            Link old = new Link(pick(r, d.principals()), pick(r, List.copyOf(d.groups().keySet())));
            if (!d.members().contains(old) && !old.member().equals(old.group())) {
                w.member(d.type(old.member()), old.member(), old.group(), d.groups().get(old.group()).subtree(), Applicability.UNKNOWN);
            }
        }
        return w.unresolvedEnds();
    }

    private static boolean read(Map<String, String> states, String subtree) {
        return !states.get(subtree).equals("NOT_COVERED") && !states.get(subtree).equals("FAILED");
    }

    private static Applicability state(Random r, Loss l, boolean fuzzy) {
        double x = r.nextDouble();
        return x < l.items() ? Applicability.UNKNOWN : fuzzy || x < 3 * l.items() ? Applicability.UNCERTAIN : Applicability.CONTEMPORARY;
    }

    // --- Counting -------------------------------------------------------------------------------------------

    private static final class Tally {
        final Map<String, Integer> counts = new TreeMap<>();
        final Map<String, Integer> reasons = new TreeMap<>();
        int falseMember;
        int falseNonMember;

        void add(AccessResult a, boolean member) {
            counts.merge("questions", 1, Integer::sum);
            counts.merge(a.outcome().name(), 1, Integer::sum);
            if (a.definitive()) {
                counts.merge("definitive", 1, Integer::sum);
            }
            falseMember += a.outcome() == Outcome.CONFIRMED && !member ? 1 : 0;
            falseNonMember += a.outcome() == Outcome.DENIED && member ? 1 : 0;
            if (a.outcome() == Outcome.UNKNOWN) {
                Set<String> named = new TreeSet<>();
                for (Reason x : a.reasons()) {
                    // A coverage reason names its entry as source/subtree/type; the others name an object.
                    String[] entry = x.detail().split("/");
                    named.add(x.code() + " | " + (entry.length == 3 ? entry[1] + ", " + entry[2] : "-"));
                }
                named.forEach(k -> reasons.merge(k, 1, Integer::sum));
            }
        }

        int count(Outcome o) {
            return counts.getOrDefault(o.name(), 0);
        }
    }

    private static Tally hidden(boolean wholeRun, Loss loss, int directories, UnaryOperator<DirectoryWorld> evaluatorSees) {
        Tally t = new Tally();
        Random r = new Random(SEED * 31 + (wholeRun ? 1 : 0));
        for (int i = 0; i < directories; i++) {
            Directory d = directory(r, 8 + r.nextInt(14), 10, 6 + r.nextInt(24), 4, .06);
            DirectoryWorld w = evaluatorSees.apply(observe(r, d, 4, loss, wholeRun));
            if (w.coverage.isEmpty()) {
                continue;
            }
            Set<Link> truth = d.truth();
            DirectoryFacts facts = w.facts();
            for (String p : d.principals()) {
                for (String g : d.groups().keySet()) {
                    t.add(w.ask(facts, d.type(p), p, g), truth.contains(new Link(p, g)));
                }
            }
        }
        return t;
    }

    private static void report(String title, Tally t) {
        StringBuilder s = new StringBuilder("## " + title + "\n\n").append(t.counts).append("\n\nFalse members: ").append(t.falseMember)
                .append(". False non-members: ").append(t.falseNonMember).append(".\n\n| Reason of an UNKNOWN | Entry | Share of the UNKNOWN |\n| --- | --- | --- |\n");
        t.reasons.forEach((k, n) -> s.append("| ").append(k).append(" | %.1f %% |%n".formatted(100.0 * n / t.count(Outcome.UNKNOWN))));
        REPORT.put(title, s + "\n");
    }

    @Test
    @DisplayName("No false answer in either direction, whatever was hidden, each entry counting for itself")
    void hiddenParts() {
        Tally t = hidden(false, Loss.USUAL, 400, w -> w);
        report("Hidden parts, each entry for itself", t);
        assertThat(t.falseMember).as("seed %s", SEED).isZero();
        assertThat(t.falseNonMember).as("seed %s", SEED).isZero();
        assertThat(t.count(Outcome.CONFIRMED)).isGreaterThan(5_000);
        assertThat(t.count(Outcome.DENIED)).isGreaterThan(5_000);
        assertThat(t.count(Outcome.UNKNOWN)).isGreaterThan(5_000);
        assertThat(t.counts.get("definitive")).isGreaterThan(5_000);
        assertThat(t.reasons.keySet().stream().map(k -> k.split(" ")[0])).contains("member-list-not-observed", "primary-group-not-observed", "premise-unknown",
                "coverage-partial", "coverage-failed", "coverage-complete-not-eligible");
    }

    @Test
    @DisplayName("No false answer either when one incomplete entry weakens the whole run, as the store decides today")
    void hiddenPartsOfOneRun() {
        Tally t = hidden(true, Loss.USUAL, 200, w -> w);
        report("Hidden parts, one run as the store decides today", t);
        assertThat(t.falseMember + t.falseNonMember).as("seed %s", SEED).isZero();
        assertThat(t.count(Outcome.CONFIRMED)).isGreaterThan(1_000);
        assertThat(t.count(Outcome.DENIED)).isGreaterThan(1_000);
    }

    @Test
    @DisplayName("Exact when everything was read: every answer is decided and equals the closure")
    void complete() {
        Tally t = new Tally();
        Random r = new Random(SEED);
        for (int i = 0; i < 150; i++) {
            Directory d = directory(r, 4 + r.nextInt(18), 10, r.nextInt(40), 3, 0);
            DirectoryWorld w = observe(r, d, 3, Loss.NONE, true);
            Set<Link> truth = d.truth();
            DirectoryFacts facts = w.facts();
            for (String p : d.principals()) {
                for (String g : d.groups().keySet()) {
                    AccessResult a = w.ask(facts, d.type(p), p, g);
                    t.add(a, truth.contains(new Link(p, g)));
                    assertThat(a.definitive()).as("directory %s, %s in %s: %s", i, p, g, a.reasons()).isTrue();
                }
            }
        }
        report("Everything read", t);
        assertThat(t.falseMember + t.falseNonMember).isZero();
    }

    @Test
    @DisplayName("The comparison finds an evaluator that takes what is missing as absent, and one that believes what is only possible")
    void wrongEvaluatorsAreFound() {
        assertThat(hidden(false, Loss.USUAL, 60, w -> {
            DirectoryWorld c = w.copy();
            List.copyOf(c.coverage.keySet()).forEach(k -> c.cover(k, EntryResult.COMPLETE_ELIGIBLE));
            return c;
        }).falseNonMember).isPositive();
        assertThat(hidden(false, Loss.USUAL, 60, w -> {
            DirectoryWorld c = w.copy();
            c.relationships.forEach((k, x) -> {
                if (x.applicability() == Applicability.UNKNOWN) {
                    w.state(k, Applicability.UNCERTAIN);
                }
            });
            return w;
        }).falseMember).isPositive();
    }

    /**
     * Every directory that would have been observed like this one, enumerated. A decision must hold in all of them; how
     * many UNKNOWN were not needed is counted. The worlds do not respect the nesting rules, so no DENIED relies on them.
     */
    @Test
    @DisplayName("A decision holds in every directory that fits the observation")
    void everyPossibleDirectory() {
        Random r = new Random(SEED * 7);
        int enumerated = 0;
        int skipped = 0;
        int wrong = 0;
        int needless = 0;
        Map<Outcome, Integer> seen = new TreeMap<>();
        for (int i = 0; i < 1500; i++) {
            Directory d = directory(r, 3 + r.nextInt(2), 2, r.nextInt(6), 3, .1);
            DirectoryWorld w = observe(r, d, 3, new Loss(.15, .1, .2, 0, .06), false);
            if (w.coverage.isEmpty()) {
                continue;
            }
            Set<Link> sure = new HashSet<>();
            List<Link> maybe = new ArrayList<>();
            Map<String, List<String>> primaries = new TreeMap<>();
            for (String g : d.groups().keySet()) {
                boolean open = !listComplete(w, g, d.groups().get(g).subtree());
                for (String p : d.principals()) {
                    var link = w.relationships.get("ad.member-of " + p + ">" + g);
                    if (link != null && link.applicability() != Applicability.UNKNOWN) {
                        sure.add(new Link(p, g));
                    } else if ((open || link != null) && !p.equals(g)) {
                        maybe.add(new Link(p, g));
                    }
                }
            }
            for (String a : d.accounts().keySet()) {
                var read = w.relationships.get("ad.primary-group " + a + ">" + d.accounts().get(a).primary());
                primaries.put(a, read != null && read.applicability() != Applicability.UNKNOWN ? List.of(d.accounts().get(a).primary())
                        : List.copyOf(d.groups().keySet()));
            }
            if (maybe.size() > 9) {
                skipped++;
                continue;
            }
            enumerated++;
            Set<Link> always = null;
            Set<Link> sometimes = new HashSet<>();
            List<String> accounts = List.copyOf(primaries.keySet());
            for (String p0 : primaries.get(accounts.get(0))) {
                for (String p1 : primaries.get(accounts.get(1))) {
                    for (int bits = 0; bits < 1 << maybe.size(); bits++) {
                        Set<Link> members = new HashSet<>(sure);
                        for (int k = 0; k < maybe.size(); k++) {
                            if ((bits >> k & 1) == 1) {
                                members.add(maybe.get(k));
                            }
                        }
                        Set<Link> t = closure(d.principals(), members, Map.of(accounts.get(0), p0, accounts.get(1), p1));
                        sometimes.addAll(t);
                        if (always == null) {
                            always = new HashSet<>(t);
                        } else {
                            always.retainAll(t);
                        }
                    }
                }
            }
            DirectoryFacts facts = w.facts();
            for (String p : d.principals()) {
                for (String g : d.groups().keySet()) {
                    Outcome o = w.ask(facts, d.type(p), p, g).outcome();
                    Link x = new Link(p, g);
                    seen.merge(o, 1, Integer::sum);
                    wrong += o == Outcome.CONFIRMED && !always.contains(x) || o == Outcome.DENIED && sometimes.contains(x) ? 1 : 0;
                    needless += o == Outcome.UNKNOWN && always.contains(x) == sometimes.contains(x) ? 1 : 0;
                }
            }
        }
        REPORT.put("Every possible directory", "## Every possible directory\n\nObservations enumerated: %d, too many directories to enumerate: %d. Questions: %s. Wrong decisions: %d. UNKNOWN although all agree: %d.%n%n"
                .formatted(enumerated, skipped, seen, wrong, needless));
        assertThat(wrong).as("seed %s", SEED).isZero();
        assertThat(enumerated).isGreaterThan(300);
        assertThat(seen.keySet()).contains(Outcome.CONFIRMED, Outcome.DENIED, Outcome.UNKNOWN);
        // An UNKNOWN that no directory justifies is allowed (OD-09 costs some), but not as the usual answer.
        assertThat(needless).isLessThan(seen.get(Outcome.UNKNOWN) / 5);
    }

    private static boolean listComplete(DirectoryWorld w, String group, String subtree) {
        var o = w.objects.get("ad.group " + group);
        EntryKey lists = DirectoryWorld.entry(subtree, "ad.member-of");
        EntryKey objects = DirectoryWorld.entry(subtree, "ad.group");
        return o != null && o.applicability() != Applicability.UNKNOWN && w.coverage.get(lists).latestResult() == EntryResult.COMPLETE_ELIGIBLE
                && w.coverage.get(objects).latestResult() == EntryResult.COMPLETE_ELIGIBLE;
    }

    @Test
    @DisplayName("Every derivation is made of observed memberships, is as short as possible and visits no group twice")
    void witnesses() {
        Random r = new Random(SEED * 13);
        int checked = 0;
        for (int i = 0; i < 100; i++) {
            Directory d = directory(r, 12, 8, 24, 3, .05);
            DirectoryWorld w = observe(r, d, 3, Loss.USUAL, false);
            if (w.coverage.isEmpty()) {
                continue;
            }
            Map<String, String> names = new TreeMap<>();
            d.principals().forEach(n -> names.put(DirectoryWorld.guid(n), n));
            DirectoryFacts facts = w.facts();
            for (String p : d.principals()) {
                for (String g : d.groups().keySet()) {
                    if (w.ask(facts, d.type(p), p, g) instanceof Confirmed c) {
                        checked++;
                        Set<String> visited = new TreeSet<>();
                        c.witness().steps().forEach(s -> {
                            var link = w.relationships.get(s.name() + " " + names.get(s.from().nativeId()) + ">" + names.get(s.to().nativeId()));
                            assertThat(link).isNotNull();
                            assertThat(s.applicability()).isEqualTo(link.applicability());
                            assertThat(s.observationId()).isEqualTo(link.latestObservation().observationId());
                            assertThat(visited.add(s.to().nativeId())).isTrue();
                        });
                        Applicability weakest = c.definitive() ? Applicability.CONTEMPORARY : Applicability.UNCERTAIN;
                        assertThat(c.witness().steps()).hasSize(shortest(w, p, g, weakest));
                        assertThat(c.definitive()).isEqualTo(shortest(w, p, g, Applicability.CONTEMPORARY) > 0);
                    }
                }
            }
        }
        assertThat(checked).isGreaterThan(1_000);
    }

    /** The number of rounds until the target is reached; -1 if it is not. */
    private static int shortest(DirectoryWorld w, String from, String to, Applicability weakest) {
        Set<String> at = new HashSet<>(Set.of(DirectoryWorld.guid(from)));
        for (int n = 1; n <= w.objects.size() + 2; n++) {
            Set<String> next = new HashSet<>();
            w.relationships.values().stream().filter(r -> r.applicability().compareTo(weakest) <= 0 && at.contains(r.from().nativeId()))
                    .forEach(r -> next.add(r.to().nativeId()));
            if (next.contains(DirectoryWorld.guid(to))) {
                return n;
            }
            at.addAll(next);
        }
        return -1;
    }

    @AfterAll
    static void write() throws IOException {
        Files.writeString(Path.of("target", "directory-membership.md"), "# Generated directories (M2-8)\n\nSeed: " + SEED + ". Shares depend on how the directories are generated: they predict no real one.\n\n"
                + String.join("", REPORT.values()));
    }
}
