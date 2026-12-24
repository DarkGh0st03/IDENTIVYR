package io.identivyr.app.core.access;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Potential;
import io.identivyr.access.Reason;
import io.identivyr.access.Witness.StepKind;
import io.identivyr.access.kubernetes.KubernetesFacts;
import io.identivyr.access.kubernetes.KubernetesRbacEvaluator;
import io.identivyr.access.kubernetes.KubernetesRequest;
import io.identivyr.app.core.CoreApplication;
import io.identivyr.app.core.access.AccessQuestion.Answer;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.testsupport.TestPorts;
import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * Laboratory tooling of M2-5, not a test and not product code: the core of the end-to-end samples of the differential
 * harness ({@code k8s_differential.py --pipeline}). It starts the real core with its real ingestion listener and a
 * disposable platform database, writes the configuration of one read plane for each source, and then answers questions
 * from what the core has published: {@code load SOURCE} reads the whole source with {@link SourceLoader}, {@code ask} is
 * the line of {@code DifferentialAdapter}, answered by the same evaluator from the loaded facts. Every question is also
 * answered as the API answers it ({@link ForwardCheck}), which {@code forward} returns and {@code changes} counts.
 *
 * <pre>
 * DifferentialCore DIRECTORY CLUSTER-UID SOURCE=namespace,namespace ...
 * </pre>
 *
 * <p>DIRECTORY must be new and private to the caller: it receives the disposable key stores and their passwords. The
 * harness adds the settings of its cluster and the short-lived token of the discovery identity.
 */
final class DifferentialCore {

    private static final String CORE = "spiffe://identivyr.lab/core";
    private static final String READ_PLANE = "spiffe://identivyr.lab/read-plane/default";
    private static final String CLUSTER_TYPES = "k8s.cluster-role,k8s.cluster-role-binding,k8s.policy-rule,k8s.binding-subject";
    private static final String CLUSTER_LINKS = "k8s.has-rule,k8s.has-subject,k8s.binds-role,k8s.subject-service-account";
    private static final String NAMESPACE_TYPES =
            "k8s.namespace,k8s.service-account,k8s.role,k8s.role-binding,k8s.policy-rule,k8s.binding-subject";

    private Loaded loaded;
    private KubernetesFacts facts;
    private String source;
    /** How often the answer of the API is another than that of the direct evaluator, and in what. */
    private final Map<String, Integer> changes = new TreeMap<>();

    private DifferentialCore() {
    }

    public static void main(String[] args) throws IOException {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        System.setOut(System.err); // the log of the core is not an answer
        try (PlatformTestDatabase database = PlatformTestDatabase.dedicated();
                ConfigurableApplicationContext context = start(database, Path.of(args[0]), args)) {
            out.println("ready");
            DifferentialCore core = new DifferentialCore();
            SourceLoader loader = context.getBean(SourceLoader.class);
            BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
            for (String line = in.readLine(); line != null; line = in.readLine()) {
                String[] f = line.split("\t", -1);
                out.println(switch (f[0]) {
                    case "load" -> core.load(loader, f[1]);
                    case "forward" -> core.forward(f);
                    case "changes" -> core.changes();
                    default -> core.ask(f);
                });
            }
        }
        System.exit(0);
    }

    private static ConfigurableApplicationContext start(PlatformTestDatabase database, Path directory, String[] args) throws IOException {
        TestServicePki pki = TestServicePki.create(directory.resolve("pki"));
        Store server = pki.issue(CORE, Usage.SERVER);
        Store client = pki.issue(READ_PLANE, Usage.CLIENT);
        Path secrets = Files.createDirectories(directory.resolve("secrets"));
        Files.writeString(secrets.resolve("service_keystore_password"), client.passwordText());
        Files.writeString(secrets.resolve("service_truststore_password"), pki.truststore().passwordText());
        int port = TestPorts.reserve();
        String p = "identivyr.observation-ingest.";
        List<String> settings = new ArrayList<>(List.of("spring.datasource.url=" + database.jdbcUrl(),
                "spring.datasource.password=" + database.appPassword(),
                "spring.datasource.hikari.data-source-properties.sslrootcert=" + PlatformTestDatabase.CERTIFICATE.file(), "server.port=0", "logging.level.root=WARN",
                p + "enabled=true", p + "port=" + port,
                p + "keystore=" + server.path(), p + "keystore-password=" + server.passwordText(),
                p + "truststore=" + pki.truststore().path(), p + "truststore-password=" + pki.truststore().passwordText(),
                p + "clients[0].identity=" + READ_PLANE));
        for (int i = 2; i < args.length; i++) {
            String[] one = args[i].split("=", 2);
            settings.addAll(policy(p + "clients[0].connector-instances[" + (i - 2) + "].", one[0], one[1], args[1]));
            Files.write(directory.resolve(one[0] + ".properties"), List.of("connector.instance=" + one[0] + "-1", "connector.type=kubernetes",
                    "connector.source=" + one[0], "connector.setting.namespaces=" + one[1], "connector.setting.cluster-uid=" + args[1],
                    "core.endpoint=https://127.0.0.1:" + port, "core.identity=" + CORE, "tls.keystore=" + client.path(),
                    "tls.truststore=" + pki.truststore().path()));
        }
        // Properties of the application, not arguments: the passwords do not appear in the list of processes.
        return new SpringApplicationBuilder(CoreApplication.class).initializers(context -> org.springframework.boot.test.util.TestPropertyValues
                .of(settings).applyTo(context)).run();
    }

    /** As in {@code admin-plane.sh}: the cluster partition and the covered namespaces, named exactly, pinned to this cluster. */
    private static List<String> policy(String p, String source, String namespaces, String cluster) {
        return List.of(p + "id=" + source + "-1", p + "source=" + source, p + "connector-type=kubernetes", p + "modes=FULL",
                p + "grants[0].partitions=cluster", p + "grants[0].object-types=" + CLUSTER_TYPES,
                p + "grants[0].relationship-types=" + CLUSTER_LINKS,
                p + "grants[1].partitions=" + List.of(namespaces.split(",")).stream().map(n -> "namespace:" + n).collect(Collectors.joining(",")),
                p + "grants[1].object-types=" + NAMESPACE_TYPES, p + "grants[1].relationship-types=k8s.in-namespace," + CLUSTER_LINKS,
                p + "consistency=POINT_IN_TIME", p + "capabilities=FULL_DISCOVERY,PAGINATION,POINT_IN_TIME_READ", p + "source-identity=" + cluster);
    }

    /** {@code load}: the run that the loaded state rests on, and how many items it has, the historical ones included. */
    private String load(SourceLoader loader, String key) {
        facts = null;
        if (!(loader.load(List.of(key)) instanceof Loaded l)) {
            return "refused";
        }
        SourceFacts s = l.sources().get(key);
        loaded = l;
        source = key;
        facts = new KubernetesFacts(s.state(), s.objects(), s.relationships(), s.coverage());
        return "loaded\t" + (s.state().latestPublished() == null ? "-" : s.state().latestPublished().runId()) + "\t" + s.objects().size()
                + "\t" + s.relationships().size();
    }

    /** {@code ask user groups verb api_group resource subresource namespace name url}; groups {@code ?} is "not declared". */
    private String ask(String[] f) {
        KubernetesRequest asked = request(f);
        if (asked == null) {
            return "REFUSED\t-\t-\t-";
        }
        AccessResult r = direct(f, asked);
        compared(f, asked, r);
        return r.outcome() + "\t" + r.currency().map(Enum::name).orElse("-") + "\t" + r.definitive() + "\t" + codes(r);
    }

    /** {@code forward}, with the fields of {@code ask}: outcome, step, account, reasons, then the outcome and the reasons of the direct access, and which steps are open. */
    private String forward(String[] f) {
        KubernetesRequest asked = request(f);
        AccessResult direct = direct(f, asked);
        Answer a = compared(f, asked, direct);
        if (a == null) {
            return "NONE\t-\t-\t-\t" + direct.outcome() + "\t" + codes(direct) + "\t";
        }
        String step = a.result() instanceof Potential p ? p.enabling().steps().stream().filter(s -> s.kind() == StepKind.IDENTITY_SWITCH)
                .map(s -> s.name() + "\t" + s.to().nativeId()).collect(Collectors.joining()) : "-\t-";
        return a.result().outcome() + "\t" + step + "\t" + codes(a.result()) + "\t" + direct.outcome() + "\t" + codes(direct) + "\t"
                + a.result().reasons().stream().filter(r -> r.code().equals("step-not-decided") || r.detail().equals("step-not-decided"))
                        .map(Reason::detail).collect(Collectors.joining(","));
    }

    /** {@code changes}: each with how often it was seen; what may not be starts with WRONG. */
    private String changes() {
        return changes.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).collect(Collectors.joining("\t"));
    }

    /** The answer of the API, compared with the direct one; null if there is none, which is wrong too. */
    private Answer compared(String[] f, KubernetesRequest asked, AccessResult direct) {
        Answer a;
        try {
            a = answer(f, asked);
        } catch (RuntimeException e) {
            changes.merge("WRONG no answer", 1, Integer::sum);
            System.err.println("WRONG no answer: " + String.join(" ", f) + ": " + e);
            return null;
        }
        changes.merge(direct.outcome() == a.result().outcome() ? "still " + direct.outcome() : direct.outcome() + " to " + a.result().outcome(), 1, Integer::sum);
        for (String w : ForwardCheck.wrong(direct, a)) {
            changes.merge("WRONG " + w, 1, Integer::sum);
            System.err.println("WRONG " + w + ": " + String.join(" ", f));
        }
        return a;
    }

    private AccessResult direct(String[] f, KubernetesRequest asked) {
        return new KubernetesRbacEvaluator().evaluate(asked.askedFor(source, f[1]), facts, KubernetesRbacEvaluator.provenance(loaded.context(), source, groups(f)));
    }

    /** The same question as the API gets it. */
    private Answer answer(String[] f, KubernetesRequest asked) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("verb", asked.verb());
        request.put("apiGroup", asked.apiGroup());
        request.put("resource", asked.resource());
        request.put("subresource", asked.subresource());
        request.put("namespace", asked.namespace());
        request.put("name", asked.name());
        request.put("url", asked.url());
        request.values().removeIf(Objects::isNull);
        return ForwardCheck.answer(loaded, KubernetesRbacEvaluator.NAME, source, Map.of("kind", "user", "name", f[1]), request,
                groups(f).<Map<String, Object>>map(g -> Map.of("declaredGroups", g)).orElse(Map.of()));
    }

    private static Optional<Set<String>> groups(String[] f) {
        return f[2].equals("?") ? Optional.empty() : Optional.of(f[2].equals("-") ? Set.of() : Set.of(f[2].split(",")));
    }

    private static KubernetesRequest request(String[] f) {
        try {
            return f[9].equals("-") ? KubernetesRequest.resource(f[3], f[4].equals("core") ? "" : f[4], one(f[5]), one(f[6]), one(f[7]), one(f[8]))
                    : KubernetesRequest.url(f[3], f[9]);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String codes(AccessResult r) {
        return r.reasons().stream().map(Reason::code).distinct().collect(Collectors.joining(","));
    }

    private static String one(String field) {
        return field.equals("-") ? null : field;
    }
}
