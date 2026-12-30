package io.identivyr.app.accessverifier;

import io.identivyr.platform.security.ServiceTls;
import io.identivyr.platform.security.commands.CommandEvent;
import io.identivyr.platform.security.commands.CommandEvent.WhenStopped;
import java.io.IOException;
import java.io.PrintStream;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.function.ToIntFunction;

/**
 * Asks a cluster, after a remediation, whether the access is really gone (M4-C, ADR-054). One short run that opens no port;
 * the host decides when to run it, with an identity and a configuration that no other component has.
 *
 * <p>Exit status: 0 everything asked was answered, or there was nothing to ask; 1 something is left for the next run;
 * 2 configuration error; 3 the core could not be asked.
 */
public final class AccessVerifierApplication {

    static final int LEFT = 1;
    static final int CONFIGURATION_ERROR = 2;
    static final int CORE_UNAVAILABLE = 3;

    private AccessVerifierApplication() {
    }

    public static void main(String[] args) {
        if (args.length > 0) {
            System.exit(record(System.err, event -> {
                System.err.println("verify-access: takes no argument");
                event.reason("unexpected-argument");
                return CONFIGURATION_ERROR;
            }));
        }
        System.exit(run(System.getenv(), System.out, System.err));
    }

    static int run(Map<String, String> environment, PrintStream out, PrintStream err) {
        return record(err, event -> run(environment, out, err, event));
    }

    private static int record(PrintStream err, ToIntFunction<CommandEvent> body) {
        return CommandEvent.record(AccessVerifierApplication.class, "identivyr-access-verifier", "verify-access", WhenStopped.SAY_SO, err, body);
    }

    private static int run(Map<String, String> environment, PrintStream out, PrintStream err, CommandEvent event) {
        AccessVerifier verifier;
        try {
            VerifierConfiguration c = VerifierConfiguration.load(environment);
            CoreChannel core = new CoreChannel(new BoundedHttps(c.core(), ServiceTls.clientContext(c.keystore(),
                    c.secret("service_keystore_password").toCharArray(), c.truststore(), c.secret("service_truststore_password").toCharArray(),
                    c.coreIdentity()), c.timeout(), "TLSv1.3"));
            Map<String, AccessVerifier.Cluster> clusters = new HashMap<>();
            for (Map.Entry<String, VerifierConfiguration.Cluster> e : c.clusters().entrySet()) {
                clusters.put(e.getKey(), new AccessVerifier.Cluster(e.getValue().uid(), new ClusterReviewer(new BoundedHttps(e.getValue().apiServer(),
                        ServiceTls.trusting(e.getValue().caFile()), c.timeout(), "TLSv1.3", "TLSv1.2"), c.secret("kubernetes_token_" + e.getKey()))));
            }
            verifier = new AccessVerifier(core, clusters, c.attempts(), c.pause(), Clock.systemUTC(), AccessVerifierApplication::sleep,
                    line -> out.println("verify-access: " + line));
        } catch (IllegalArgumentException | IOException | GeneralSecurityException e) {
            err.println("verify-access: configuration error: " + e.getMessage());
            event.failed(e).reason("configuration-error");
            return CONFIGURATION_ERROR;
        }
        try {
            AccessVerifier.Result result = verifier.pass();
            event.count("answered", result.answered()).count("left", result.left());
            out.println("verify-access: " + result.answered() + " answered, " + result.left() + " left");
            return result.left() == 0 ? 0 : LEFT;
        } catch (IOException e) {
            err.println("verify-access: the core gave no usable answer (" + e.getMessage() + ")");
            event.failed(e).reason("core-unavailable");
            return CORE_UNAVAILABLE;
        }
    }

    private static void sleep(Duration duration) {
        try {
            Thread.sleep(duration);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", e);
        }
    }
}
