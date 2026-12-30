package io.identivyr.app.core.projection;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.observation.ObservationIngestProperties.Grant;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.observation.ConsistencyClass;
import io.identivyr.observation.CoverageStatus;
import io.identivyr.observation.Uncertainty;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

/**
 * Whether the core gives the same answers before and after a change of how it reads (docs/architecture.md, Large sources): two versions of
 * its classes, in one process, read the same database at the same time and are asked the same questions. The whole documents are compared.
 * Started by {@code experiments.py java AnswersIT --own}; no build compiles or runs it.
 *
 * <p>The sources are generated with what makes an answer hard: items that a later run does not find, entries read in part or not at all, parts
 * that are missing or cannot be read, references to nothing, a source that is no longer configured, and types that no evaluator uses.
 *
 * <p>Parameters: {@code identivyr.answers.before}, a directory that holds the classes of the version before in {@code backend/.../target/classes};
 * {@code .samples}, {@code .seed}.
 */
class AnswersIT {

    private static final List<String> WIDE = List.of("k8s.cluster-role", "k8s.cluster-role-binding", "k8s.policy-rule", "k8s.binding-subject");
    private static final List<String> OWN = List.of("k8s.namespace", "k8s.service-account", "k8s.role", "k8s.role-binding", "k8s.policy-rule", "k8s.binding-subject",
            "k8s.workload", "k8s.workload-reference");
    private static final List<String> LINKS = List.of("k8s.has-rule", "k8s.has-subject", "k8s.binds-role", "k8s.subject-service-account");
    private static final List<String> OWN_LINKS = List.of("k8s.has-rule", "k8s.has-subject", "k8s.binds-role", "k8s.subject-service-account", "k8s.in-namespace", "k8s.runs-as",
            "k8s.cites");
    private static final String OU = "subtree:ou=people,dc=lab";

    /** Classes of one version of the product, and everything else from here. */
    private static final class Version extends URLClassLoader {

        Version(List<Path> classes) {
            super(classes.stream().map(Version::url).toArray(URL[]::new), AnswersIT.class.getClassLoader());
        }

        private static URL url(Path p) {
            try {
                return p.toUri().toURL();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (!name.startsWith("io.identivyr.")) {
                return super.loadClass(name, resolve);
            }
            synchronized (getClassLoadingLock(name)) {
                Class<?> found = findLoadedClass(name);
                if (found == null && name.contains("AnswersITSide")) {
                    try (InputStream in = getParent().getResourceAsStream(name.replace('.', '/') + ".class")) {
                        byte[] code = in.readAllBytes();
                        found = defineClass(name, code, 0, code.length);
                    } catch (IOException e) {
                        throw new ClassNotFoundException(name, e);
                    }
                }
                return found == null ? findClass(name) : found;
            }
        }

        @SuppressWarnings("unchecked")
        Map<String, String> answers(DataSource data, Instant now, List<Object[]> instances, List<String[]> questions, int page, int items) throws Exception {
            return (Map<String, String>) loadClass("io.identivyr.app.core.access.AnswersITSide")
                    .getMethod("answers", DataSource.class, Instant.class, List.class, List.class, int.class, int.class).invoke(null, data, now, instances, questions, page, items);
        }
    }

    private static List<Path> classes(Path root) throws IOException {
        try (Stream<Path> all = Files.walk(root.resolve("backend"), 6)) {
            return all.filter(p -> p.endsWith("target/classes") && !p.toString().contains("node_modules")).toList();
        }
    }

    private Random random;
    private int faults;

    @Test
    void sameAnswers() throws Exception {
        Path here = Path.of(System.getProperty("identivyr.answers.after"));
        Version before = new Version(classes(Path.of(System.getProperty("identivyr.answers.before"))));
        Version after = new Version(classes(here));
        long seed = Long.getLong("identivyr.answers.seed", 1);
        Map<String, Integer> counts = new TreeMap<>();
        List<String> different = new ArrayList<>();
        for (int sample = 0; sample < Integer.getInteger("identivyr.answers.samples"); sample++) {
            random = new Random(seed * 100_000 + sample);
            // A database of its own: a sample sees every source that was ever observed in it.
            try (PlatformTestDatabase db = PlatformTestDatabase.dedicated()) {
                for (int part = 0; part < 8; part++) {
                    one(db, before, after, sample + "." + part, counts, different);
                }
            }
            System.out.println("ANSWERS " + sample + " " + counts + " different " + different.size());
        }
        Files.writeString(Path.of("target", "answers.json"), "{\"counts\": \"" + counts + "\", \"different\": " + different.size() + "}\n");
        assertThat(different.stream().limit(5)).isEmpty();
    }

    private void one(PlatformTestDatabase db, Version before, Version after, String name, Map<String, Integer> counts, List<String> different) throws Exception {
        ProjectionLab lab = new ProjectionLab(db);
        String cluster = ProjectionLab.key("k");
        String hr = ProjectionLab.key("hr");
        String ad = ProjectionLab.key("ad");
        int namespaces = 1 + random.nextInt(4);
        faults = List.of(0, 1, 12).get(random.nextInt(3));
        List<Object[]> grants = new ArrayList<>(List.<Object[]>of(new Object[] {"cluster", WIDE, LINKS}));
        for (int n = 0; n < namespaces; n++) {
            grants.add(new Object[] {"namespace:ns" + n, OWN, OWN_LINKS});
        }
        List<Object[]> instances = new ArrayList<>(List.of(new Object[] {cluster, cluster, "kubernetes", "uid", grants},
                new Object[] {hr, hr, "hr-csv", "uid", List.<Object[]>of(new Object[] {"source", List.of("hr.employee"), List.of()})},
                new Object[] {ad, ad, "active-directory", "uid", List.<Object[]>of(new Object[] {OU, List.of("ad.user", "ad.group"), List.of("ad.member-of", "ad.primary-group")})}));
        for (Object[] i : instances) {
            configure(lab, i);
        }
        int runs = 1 + random.nextInt(3);
        for (int r = 0; r < runs; r++) {
            cluster(lab.run(cluster), namespaces, grants);
            lab.advance(Duration.ofMinutes(1 + random.nextInt(600)));
        }
        people(lab, hr, ad);
        if (chance(4)) {
            lab.advance(Duration.ofDays(random.nextInt(30)));
        }
        if (chance(10)) {
            lab.run(cluster).fail();
        }
        List<Object[]> asked = chance(12) ? instances.subList(1, 3) : instances;
        int page = List.of(3, 7, 50, 500).get(random.nextInt(4));
        List<String[]> questions = questions(cluster, namespaces);
        for (int i = 0; i < 12; i++) {
            // PERSON-n becomes the identifier of a person, which each version finds by itself.
            String who = chance(2) ? "{\"kind\":\"person\",\"identityId\":\"PERSON-" + i + "\"}" : "{\"kind\":\"account\",\"type\":\"ad.user\",\"nativeId\":\"" + guid("a", random.nextInt(21)) + "\"}";
            questions.add(new String[] {"forward", "{\"format\":\"access-question/1\",\"domain\":\"active-directory-membership\",\"source\":\"" + ad + "\",\"subject\":" + who
                    + "," + member() + "}"});
        }
        questions.add(new String[] {"inverse", "{\"format\":\"inverse-access-question/1\",\"domain\":\"active-directory-membership\",\"source\":\"" + ad + "\"," + member() + "}"});
        Map<String, String> old = before.answers(lab.dataSource, lab.now, asked, questions, page, 100_000);
        Map<String, String> now = after.answers(lab.dataSource, lab.now, asked, questions, page, 100_000);
        assertThat(now.keySet()).containsExactlyElementsOf(old.keySet());
        old.forEach((what, answer) -> {
            String kind = what.replaceFirst("^[0-9]+ ", "").replaceFirst(" .*", "");
            String outcome = answer.startsWith("REFUSED") || answer.startsWith("FAILED") ? answer.replaceAll("[0-9]+", "#").replaceFirst("(?s)(FAILED .{0,160}).*", "$1") : answer.contains("\"outcome\":\"")
                    ? answer.replaceFirst("(?s).*?\"outcome\":\"([A-Z]+)\".*", "$1") : "whole";
            counts.merge(kind + " " + outcome, 1, Integer::sum);
            if (!answer.equals(now.get(what))) {
                different.add(name + " " + what + "\n  before " + around(answer, now.get(what)) + "\n  after  " + around(now.get(what), answer));
                System.out.println("DIFFERENT " + different.getLast());
            }
        });
    }

    private static String around(String a, String b) {
        int i = 0;
        while (i < Math.min(a.length(), b.length()) && a.charAt(i) == b.charAt(i)) {
            i++;
        }
        return a.substring(Math.max(0, i - 150), Math.min(a.length(), i + 250));
    }

    @SuppressWarnings("unchecked")
    private static void configure(ProjectionLab lab, Object[] i) {
        lab.configure((String) i[0], (String) i[1], (String) i[2], (String) i[3], ((List<Object[]>) i[4]).stream()
                .map(g -> ProjectionLab.grant((String) g[0], (List<String>) g[1], (List<String>) g[2])).toArray(Grant[]::new));
    }

    private boolean chance(int oneIn) {
        return random.nextInt(oneIn) == 0;
    }

    /** One cluster in three has no faults, and one has few: with many, nearly every answer is UNKNOWN. */
    private boolean fault(int oneIn) {
        return faults > 0 && random.nextInt(oneIn * faults) == 0;
    }

    private String pick(String... of) {
        return of[random.nextInt(of.length)];
    }

    /** Each run holds most of the same items, so that some are found again and some are not. */
    @SuppressWarnings("unchecked")
    private void cluster(ProjectionLab.Run run, int namespaces, List<Object[]> grants) {
        for (Object[] g : grants) {
            for (List<String> types : List.of((List<String>) g[1], (List<String>) g[2])) {
                for (String t : types) {
                    if (fault(40)) {
                        run.status((String) g[0], t, CoverageStatus.PARTIAL);
                    } else if (fault(80)) {
                        run.consistency((String) g[0], t, ConsistencyClass.FUZZY);
                    }
                }
            }
        }
        for (int n = -1; n < namespaces; n++) {
            String p = n < 0 ? "cluster" : "namespace:ns" + n;
            String ns = n < 0 ? "c" : "ns" + n;
            if (n >= 0) {
                run.object(p, "k8s.namespace", ns);
                for (int a = 0; a < 5; a++) {
                    if (!fault(8)) {
                        String id = ns + "-sa" + a;
                        if (fault(30)) {
                            run.observed(p, "k8s.service-account", id, Map.of("namespace", ns));
                        } else {
                            run.object(p, "k8s.service-account", id, uncertain(), "name", "sa" + a, "namespace", ns);
                        }
                        run.relationship(p, "k8s.in-namespace", "k8s.service-account", id, "k8s.namespace", ns);
                        run.object(p, "k8s.workload", ns + "-w" + a, "kind", "Deployment");
                        run.relationship(p, "k8s.runs-as", "k8s.workload", ns + "-w" + a, "k8s.service-account", id);
                    }
                }
            }
            String role = n < 0 ? "k8s.cluster-role" : "k8s.role";
            for (int r = 0; r < 4; r++) {
                if (fault(9)) {
                    continue;
                }
                String id = ns + "-r" + r;
                int rules = random.nextInt(4);
                run.object(p, role, id, uncertain(), "name", "r" + r, "namespace", ns, "rule_count", "" + (fault(15) ? rules + 1 : rules));
                for (int k = 0; k < rules; k++) {
                    String rule = id + ":" + k;
                    if (!fault(25)) {
                        run.object(p, "k8s.policy-rule", rule, uncertain(), "verbs", fault(25) ? "[" : "[\"" + pick("get", "list", "*", "create", "impersonate", "bind") + "\"]", "api_groups",
                                "[\"" + pick("", "", "apps", "*") + "\"]", "resources", "[\"" + pick("pods", "secrets", "serviceaccounts", "*", "deployments") + "\"]",
                                "resource_names", chance(4) ? "[\"" + pick("sa0", "sa9", "x") + "\"]" : "[]", "occurrences", fault(20) ? "2" : "1");
                    }
                    if (!fault(25)) {
                        run.relationship(p, "k8s.has-rule", role, id, "k8s.policy-rule", rule);
                    }
                }
            }
            String binding = n < 0 ? "k8s.cluster-role-binding" : "k8s.role-binding";
            for (int b = 0; b < 5; b++) {
                if (fault(9)) {
                    continue;
                }
                String id = ns + "-b" + b;
                boolean wide = n < 0 || chance(3);
                int subjects = random.nextInt(4);
                String to = "r" + random.nextInt(5);
                run.object(p, binding, id, uncertain(), "name", "b" + b, "role_ref_kind", fault(40) ? "Other" : wide ? "ClusterRole" : "Role", "role_ref_name", to, "subject_count",
                        "" + (fault(15) ? subjects + 1 : subjects));
                run.relationship(p, "k8s.binds-role", binding, id, wide ? "k8s.cluster-role" : "k8s.role", (wide ? "c-" : ns + "-") + to);
                for (int k = 0; k < subjects; k++) {
                    String subject = id + ":" + k;
                    String of = "ns" + random.nextInt(namespaces);
                    String account = "sa" + random.nextInt(6);
                    if (!fault(25)) {
                        switch (random.nextInt(8)) {
                            case 0 -> run.object(p, "k8s.binding-subject", subject, "kind", "User", "name", pick("alice", " ", "system:serviceaccount:ns0:sa1", "system:serviceaccount:ns9:sa"));
                            case 1 -> run.object(p, "k8s.binding-subject", subject, "kind", "Group", "name", pick("system:serviceaccounts", "system:serviceaccounts:ns0", "ops", "system:authenticated"));
                            case 2 -> run.object(p, "k8s.binding-subject", subject, "kind", pick("ServiceAccount", "Robot"), "name", account);
                            default -> run.object(p, "k8s.binding-subject", subject, uncertain(), "kind", "ServiceAccount", "name", account, "namespace", of);
                        }
                    }
                    if (!fault(25)) {
                        run.relationship(p, "k8s.has-subject", binding, id, "k8s.binding-subject", subject, fault(20) ? new Uncertainty[] {Uncertainty.CONCURRENT_CHANGE_POSSIBLE}
                                : new Uncertainty[0]);
                        run.relationship(p, "k8s.subject-service-account", "k8s.binding-subject", subject, "k8s.service-account", of + "-" + account);
                    }
                }
            }
        }
        assertThat(run.publish()).isEqualTo("PUBLISHED");
    }

    private java.util.Set<Uncertainty> uncertain() {
        return fault(25) ? java.util.Set.of(Uncertainty.CONCURRENT_CHANGE_POSSIBLE) : java.util.Set.of();
    }

    private void people(ProjectionLab lab, String hr, String ad) {
        for (int r = 0; r < 1 + random.nextInt(2); r++) {
            ProjectionLab.Run employees = lab.run(hr);
            for (int i = 0; i < 12; i++) {
                if (!fault(8)) {
                    employees.object("source", "hr.employee", "E" + i, "employment_status", pick("ACTIVE", "TERMINATED"));
                }
            }
            assertThat(employees.publish()).isEqualTo("PUBLISHED");
            ProjectionLab.Run users = lab.run(ad);
            for (int i = 0; i < 20; i++) {
                if (fault(8)) {
                    continue;
                }
                users.object(OU, "ad.user", guid("a", i), fault(4) ? "description" : "employee_id", "E" + random.nextInt(14));
                users.relationship(OU, "ad.member-of", "ad.user", guid("a", i), "ad.group", guid("b", random.nextInt(4)));
            }
            for (int i = 0; i < 3; i++) {
                users.object(OU, "ad.group", guid("b", i));
            }
            if (fault(5)) {
                users.status(OU, "ad.user", CoverageStatus.PARTIAL);
            }
            assertThat(users.publish()).isEqualTo("PUBLISHED");
            lab.advance(Duration.ofMinutes(5));
        }
    }

    private List<String[]> questions(String source, int namespaces) {
        List<String[]> out = new ArrayList<>();
        for (int i = 0; i < 30; i++) {
            out.add(new String[] {"forward", start("access-question/1", source) + subject(namespaces) + "," + request(namespaces) + (chance(6)
                    ? ",\"hypotheses\":{\"declaredGroups\":[\"ops\"]}" : "") + "}"});
        }
        for (int i = 0; i < 6; i++) {
            out.add(new String[] {"inverse", start("inverse-access-question/1", source) + request(namespaces) + "}"});
            out.add(new String[] {"reach", start("access-reach-question/1", source) + subject(namespaces) + (chance(3) ? ",\"within\":\"ns0\"" : "") + "}"});
            out.add(new String[] {"steps", start("access-steps-question/1", source) + subject(namespaces) + "}"});
        }
        return out;
    }

    private static String start(String format, String source) {
        return "{\"format\":\"" + format + "\",\"domain\":\"kubernetes-rbac\",\"source\":\"" + source + "\",";
    }

    private String subject(int namespaces) {
        return "\"subject\":{\"kind\":\"user\",\"name\":\"" + (chance(8) ? "alice" : "system:serviceaccount:ns" + random.nextInt(namespaces) + ":sa" + random.nextInt(6)) + "\"}";
    }

    private static String guid(String kind, int i) {
        return "%s0000000-0000-4000-8000-%012d".formatted(kind, i);
    }

    private String member() {
        return "\"request\":{\"action\":\"member\",\"type\":\"ad.group\",\"nativeId\":\"" + guid("b", random.nextInt(4)) + "\"}";
    }

    private String request(int namespaces) {
        String resource = pick("pods", "secrets", "serviceaccounts", "deployments");
        boolean everywhere = chance(5);
        return "\"request\":{\"verb\":\"" + (everywhere ? "list" : pick("get", "list", "create", "impersonate")) + "\",\"apiGroup\":\"" + (resource.equals("deployments") ? "apps" : "") + "\",\"resource\":\"" + resource
                + "\"" + (everywhere ? "" : ",\"namespace\":\"ns" + random.nextInt(namespaces) + "\"") + (!everywhere && chance(3) ? ",\"name\":\"" + pick("x", "sa0") + "\"" : "") + "}";
    }
}
