package io.identivyr.app.executor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpExchange;
import io.identivyr.app.executor.http.BoundedHttp;
import io.identivyr.app.executor.kubernetes.KubernetesTarget;
import io.identivyr.app.executor.kubernetes.KubernetesTarget.Deletion;
import io.identivyr.app.executor.kubernetes.KubernetesTarget.Found;
import io.identivyr.app.executor.kubernetes.KubernetesTarget.UnreadableException;
import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.platform.security.ServiceTls;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The executor against a real API server, with its real identity: {@code admin-plane.sh kubernetes-executor} prepares
 * the cluster and runs it. Its name keeps it out of the ordinary suite, which has no cluster. The authority is still
 * the stand-in. What the other tests assume about Kubernetes is checked here.
 */
class ExecutorLabCheck {

    private static Path lab;
    private static Properties target;
    private static String namespace;

    private ExecutorHarness executor;
    private KubernetesTarget direct;
    private final List<String> created = new ArrayList<>();

    @BeforeAll
    static void readTarget() throws IOException {
        lab = Path.of(System.getenv("IDV_EXECUTOR_LAB"));
        target = new Properties();
        try (var in = Files.newBufferedReader(lab.resolve("executor/target.properties"))) {
            target.load(in);
        }
        namespace = target.getProperty("kubernetes.namespaces").split(",")[0];
    }

    @BeforeEach
    void start() throws Exception {
        executor = new ExecutorHarness();
        through(URI.create(target.getProperty("kubernetes.api-server")));
        executor.set("kubernetes.timeout", "PT5S");
        executor.set("executor.quiet-period", "PT5S");
        String token = Files.readString(lab.resolve("executor/kubernetes_token")).strip();
        executor.secret(ExecutorConfiguration.KUBERNETES_TOKEN, token);
        direct = new KubernetesTarget(new BoundedHttp(URI.create(target.getProperty("kubernetes.api-server")),
                ServiceTls.trusting(ca()), Duration.ofSeconds(5), "TLSv1.3"), token);
    }

    @AfterEach
    void stop() throws Exception {
        for (String name : created) {
            if (!uid(name).isEmpty()) {
                kubectl("patch", "rolebinding", name, "--type=merge", "-p", "{\"metadata\":{\"finalizers\":null}}");
                kubectl("delete", "rolebinding", name, "--ignore-not-found");
            }
        }
        executor.close();
    }

    @Test
    @DisplayName("An approved binding is deleted, and nothing else in its namespace")
    void deletes() throws Exception {
        RoleBindingDeletion operation = approved(create("idv-lab-" + UUID.randomUUID()));
        String before = kubectl("get", "rolebindings", "-o", "name");
        ended(operation, 0, "CLAIMED APPLYING APPLIED", AttemptOutcome.APPLIED);
        assertThat(uid(operation.name())).isEmpty();
        assertThat(before.lines().filter(l -> !l.endsWith("/" + operation.name())).toList())
                .isEqualTo(kubectl("get", "rolebindings", "-o", "name").lines().toList());
        assertThat(executor.log.toString()).doesNotContain(Files.readString(lab.resolve("executor/kubernetes_token")).strip());
    }

    @Test
    @DisplayName("A name with characters that mean something in a URL names that binding only")
    void encodedName() throws Exception {
        RoleBindingDeletion operation = approved(create("ci:deploy?x=1#a-" + UUID.randomUUID()));
        ended(operation, 0, "CLAIMED APPLYING APPLIED", AttemptOutcome.APPLIED);
        assertThat(uid(operation.name())).isEmpty();
    }

    @Test
    @DisplayName("Already gone: the cluster's own 404 is recognised")
    void absent() throws Exception {
        RoleBindingDeletion operation = approved(create("idv-lab-" + UUID.randomUUID()));
        kubectl("delete", "rolebinding", operation.name());
        ended(operation, 0, "CLAIMED FOUND_ABSENT", AttemptOutcome.FOUND_ABSENT);
    }

    @Test
    @DisplayName("Gate 2: a recreated binding and a second subject are left alone")
    void changed() throws Exception {
        RoleBindingDeletion recreated = approved(create("idv-lab-" + UUID.randomUUID()));
        kubectl("delete", "rolebinding", recreated.name());
        create(recreated.name());
        RoleBindingDeletion extended = approved(create("idv-lab-" + UUID.randomUUID()));
        kubectl("patch", "rolebinding", extended.name(), "--type=json", "-p",
                "[{\"op\":\"add\",\"path\":\"/subjects/-\",\"value\":{\"kind\":\"ServiceAccount\",\"namespace\":\"" + namespace + "\",\"name\":\"other\"}}]");
        ended(recreated, 0, "CLAIMED PRECONDITION_CHANGED", AttemptOutcome.PRECONDITION_CHANGED);
        assertThat(executor.history(extended)).containsExactly("CLAIMED PRECONDITION_CHANGED");
        assertThat(uid(recreated.name())).isNotEmpty();
        assertThat(uid(extended.name())).isEqualTo(extended.uid());
    }

    @Test
    @DisplayName("The cluster itself refuses a deletion with another UID or an older version")
    void preconditions() throws Exception {
        RoleBindingDeletion operation = create("idv-lab-" + UUID.randomUUID());
        Found read = direct.read(operation.clusterUid(), namespace, operation.name()).orElseThrow();
        String version = read.binding().resourceVersion();
        assertThat(direct.delete(namespace, operation.name(), UUID.randomUUID().toString(), version, () -> true)).isEqualTo(Deletion.REFUSED);
        kubectl("label", "rolebinding", operation.name(), "changed=yes");
        assertThat(direct.delete(namespace, operation.name(), operation.uid(), version, () -> true)).isEqualTo(Deletion.REFUSED);
        assertThat(uid(operation.name())).isEqualTo(operation.uid());
    }

    @Test
    @DisplayName("A binding held by a finalizer is not touched, and its deletion would not pass for done")
    void finalizer() throws Exception {
        RoleBindingDeletion operation = approved(create("idv-lab-" + UUID.randomUUID()));
        kubectl("patch", "rolebinding", operation.name(), "--type=merge", "-p", "{\"metadata\":{\"finalizers\":[\"identivyr.lab/hold\"]}}");
        ended(operation, 0, "CLAIMED REFUSED", AttemptOutcome.REFUSED);
        Found held = direct.read(operation.clusterUid(), namespace, operation.name()).orElseThrow();
        assertThat(direct.delete(namespace, operation.name(), operation.uid(), held.binding().resourceVersion(), () -> true)).isEqualTo(Deletion.UNCERTAIN);
        assertThat(uid(operation.name())).isEqualTo(operation.uid());
    }

    @Test
    @DisplayName("Outside the covered namespaces the identity cannot read or delete")
    void outside() throws Exception {
        String cluster = target.getProperty("cluster-uid");
        assertThat(direct.clusterUid()).isEqualTo(cluster);
        for (String other : List.of("idv-outside", "kube-system", "identivyr-system")) {
            assertThatThrownBy(() -> direct.read(cluster, other, "any")).isInstanceOf(UnreadableException.class).hasMessage("status-403");
            assertThat(direct.delete(other, "any", UUID.randomUUID().toString(), "1", () -> true)).isEqualTo(Deletion.REFUSED);
        }
    }

    @Test
    @DisplayName("A stolen credential cannot delete IDENTIVYR's own bindings: the cluster refuses, whatever the executor would do")
    void admissionPolicy() throws Exception {
        for (String name : List.of("identivyr-discovery", "identivyr-executor")) {
            var own = direct.read(target.getProperty("cluster-uid"), namespace, name).orElseThrow().binding();
            assertThat(direct.delete(namespace, name, own.uid(), own.resourceVersion(), () -> true)).isEqualTo(Deletion.REFUSED);
            assertThat(uid(name)).isEqualTo(own.uid());
        }
    }

    @Test
    @DisplayName("Gate 4: the deletion happens and its answer is lost: UNKNOWN, then FOUND_ABSENT")
    void lostAnswer() throws Exception {
        RoleBindingDeletion operation = approved(create("idv-lab-" + UUID.randomUUID()));
        try (LostAnswer network = new LostAnswer(operation)) {
            through(network.endpoint());
            ended(operation, Executor.Result.UNSETTLED.status(), "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
        }
        awaitGone(operation);
        through(URI.create(target.getProperty("kubernetes.api-server")));
        assertThat(executor.execute().status()).as("%s", executor.log).isZero();
        assertThat(executor.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN FOUND_ABSENT");
        assertThat(executor.authority.reports(operation)).containsExactly(List.of(AttemptOutcome.UNKNOWN, AttemptOutcome.FOUND_ABSENT));
    }

    @Test
    @DisplayName("Gate 4: the cluster deletes and the answer is 504: UNKNOWN, and only reading the cluster again settles it")
    void deletedAndTimedOut() throws Exception {
        RoleBindingDeletion operation = approved(create("idv-lab-" + UUID.randomUUID()));
        try (Gateway gateway = new Gateway(true)) {
            executor.kubernetes(gateway.endpoint(), ExecutorHarness.Pki.get().pki.caCertificate(), target.getProperty("kubernetes.namespaces"));
            ended(operation, Executor.Result.UNSETTLED.status(), "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
            assertThat(gateway.deletion).as("the cluster's own answer, which the executor never saw").isEqualTo(200);
            assertThat(uid(operation.name())).isEmpty();
            assertThat(executor.execute().status()).as("%s", executor.log).isZero();
        }
        assertThat(executor.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN FOUND_ABSENT");
        assertThat(executor.authority.reports(operation)).containsExactly(List.of(AttemptOutcome.UNKNOWN, AttemptOutcome.FOUND_ABSENT));
    }

    @Test
    @DisplayName("Gate 4: a 504 for a deletion that never arrived: not applied only when the same UID is read after the quiet period")
    void timedOutBeforeDeletion() throws Exception {
        RoleBindingDeletion operation = approved(create("idv-lab-" + UUID.randomUUID()));
        try (Gateway gateway = new Gateway(false)) {
            executor.kubernetes(gateway.endpoint(), ExecutorHarness.Pki.get().pki.caCertificate(), target.getProperty("kubernetes.namespaces"));
            ended(operation, Executor.Result.UNSETTLED.status(), "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN);
        }
        through(URI.create(target.getProperty("kubernetes.api-server")));
        assertThat(uid(operation.name())).isEqualTo(operation.uid());
        ended(operation, Executor.Result.UNSETTLED.status(), "CLAIMED APPLYING UNKNOWN", AttemptOutcome.UNKNOWN); // Too early.
        Thread.sleep(Duration.ofSeconds(6));
        assertThat(executor.execute().status()).as("%s", executor.log).isZero();
        assertThat(executor.history(operation)).containsExactly("CLAIMED APPLYING UNKNOWN NOT_APPLIED", "CLAIMED APPLYING APPLIED");
        assertThat(uid(operation.name())).isEmpty();
    }

    @Test
    @DisplayName("Gate 3: the process is killed after the cluster deleted and before it knows")
    void killed() throws Exception {
        RoleBindingDeletion operation = approved(create("idv-lab-" + UUID.randomUUID()));
        executor.set("kubernetes.timeout", "PT60S");
        executor.set("executor.quiet-period", "PT60S");
        try (LostAnswer network = new LostAnswer(operation)) {
            through(network.endpoint());
            Process process = executor.start();
            network.await();
            awaitGone(operation);
            assertThat(executor.history(operation)).containsExactly("CLAIMED APPLYING");
            ExecutorHarness.kill(process);
        }
        through(URI.create(target.getProperty("kubernetes.api-server")));
        ended(operation, 0, "CLAIMED APPLYING UNKNOWN FOUND_ABSENT", AttemptOutcome.FOUND_ABSENT);
    }

    /** One run of the executor, and how it must end. */
    private void ended(RoleBindingDeletion operation, int status, String history, AttemptOutcome... reports) throws IOException {
        assertThat(executor.execute().status()).as("%s", executor.log).isEqualTo(status);
        assertThat(executor.history(operation)).as("%s", executor.log).containsExactly(history);
        assertThat(executor.authority.reports(operation)).containsExactly(List.of(reports));
    }

    private void through(URI server) {
        executor.kubernetes(server, ca(), target.getProperty("kubernetes.namespaces"));
    }

    private static Path ca() {
        return Path.of(target.getProperty("kubernetes.ca-file"));
    }

    private RoleBindingDeletion approved(RoleBindingDeletion operation) {
        executor.authority.approve(operation);
        return operation;
    }

    /** Creates a binding as the lab's administrator, and the operation that removes it. */
    private RoleBindingDeletion create(String name) throws Exception {
        created.add(name);
        kubectl("create", "rolebinding", name, "--clusterrole=view", "--serviceaccount=" + namespace + ":deployer");
        return ExecutorHarness.operation(namespace, name, "view", namespace, "deployer", target.getProperty("cluster-uid"), uid(name),
                Instant.now().plusSeconds(3600));
    }

    private static String uid(String name) throws Exception {
        return kubectl("get", "rolebinding", name, "--ignore-not-found", "-o", "jsonpath={.metadata.uid}");
    }

    private static void awaitGone(RoleBindingDeletion operation) throws Exception {
        long end = System.nanoTime() + Duration.ofSeconds(30).toNanos();
        while (!uid(operation.name()).isEmpty()) {
            assertThat(System.nanoTime()).as("the deletion reached the cluster").isLessThan(end);
        }
    }

    private static String kubectl(String... arguments) throws Exception {
        List<String> command = new ArrayList<>(List.of(System.getenv("IDV_KUBECTL"), "--kubeconfig", lab.resolve("admin/kubeconfig").toString(),
                "--context", "kind-identivyr", "-n", namespace));
        command.addAll(List.of(arguments));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
        assertThat(process.waitFor()).as("kubectl %s: %s", arguments[0], output).isZero();
        return output;
    }

    /** A gateway in front of the real API server that answers every deletion with 504, after passing it on or not. */
    private static final class Gateway extends LocalHttps {
        private final BoundedHttp cluster = new BoundedHttp(URI.create(target.getProperty("kubernetes.api-server")),
                ServiceTls.trusting(ca()), Duration.ofSeconds(5), "TLSv1.3");
        private final boolean passDeletions;
        /** The cluster's answer to the deletion. */
        volatile int deletion;

        Gateway(boolean passDeletions) throws Exception {
            super(ExecutorHarness.Pki.get().cluster, null);
            this.passDeletions = passDeletions;
        }

        @Override
        Reply answer(HttpExchange exchange, String request, String body) throws IOException {
            String method = exchange.getRequestMethod();
            boolean delete = method.equals("DELETE");
            if (delete && !passDeletions) {
                return new Reply(504, "");
            }
            var response = cluster.send(cluster.request(exchange.getRequestURI().getRawPath())
                    .header("Authorization", exchange.getRequestHeaders().getFirst("Authorization"))
                    .header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofString(body)).build());
            if (delete) {
                deletion = response.status();
                return new Reply(504, "");
            }
            return new Reply(response.status(), new String(response.body(), StandardCharsets.UTF_8));
        }
    }

    /**
     * A network that carries everything until the ledger says APPLYING, and from then on only what the executor sends:
     * the deletion arrives, its answer does not. It sees TLS records only.
     */
    private final class LostAnswer implements AutoCloseable {
        private final URI server = URI.create(target.getProperty("kubernetes.api-server"));
        private final ServerSocket listener = new ServerSocket(0, 16, InetAddress.getLoopbackAddress());
        private final List<Socket> sockets = new ArrayList<>();
        private final CountDownLatch reached = new CountDownLatch(1);
        private final RoleBindingDeletion operation;

        LostAnswer(RoleBindingDeletion operation) throws IOException {
            this.operation = operation;
            Thread.ofVirtual().start(() -> {
                try {
                    while (true) {
                        Socket client = keep(listener.accept());
                        Socket cluster = keep(new Socket(server.getHost(), server.getPort()));
                        Thread.ofVirtual().start(() -> carry(client, cluster, true));
                        Thread.ofVirtual().start(() -> carry(cluster, client, false));
                    }
                } catch (IOException e) {
                    // Closed.
                }
            });
        }

        URI endpoint() {
            return URI.create("https://127.0.0.1:" + listener.getLocalPort());
        }

        void await() throws InterruptedException {
            assertThat(reached.await(60, TimeUnit.SECONDS)).as("the deletion was sent").isTrue();
        }

        private synchronized Socket keep(Socket socket) {
            sockets.add(socket);
            return socket;
        }

        private void carry(Socket from, Socket to, boolean request) {
            try {
                InputStream in = from.getInputStream();
                OutputStream out = to.getOutputStream();
                byte[] buffer = new byte[16384];
                for (int n = in.read(buffer); n >= 0; n = in.read(buffer)) {
                    if (request && executor.history(operation).stream().anyMatch(h -> h.endsWith("APPLYING"))) {
                        reached.countDown();
                    }
                    if (request || reached.getCount() > 0) {
                        out.write(buffer, 0, n);
                    }
                }
            } catch (IOException e) {
                // Closed.
            }
        }

        @Override
        public synchronized void close() throws IOException {
            listener.close();
            for (Socket socket : sockets) {
                socket.close();
            }
        }
    }
}
