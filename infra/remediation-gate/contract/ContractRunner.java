import io.identivyr.approval.AttemptOutcome;
import io.identivyr.approval.GrantRejectedException;
import io.identivyr.approval.GrantVerifier;
import io.identivyr.approval.RoleBindingDeletion;
import io.identivyr.remediation.ExecutionState;
import io.identivyr.remediation.ObservedRoleBinding;
import io.identivyr.remediation.PreconditionCheck;
import io.identivyr.remediation.VerificationResult;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Asks the merged contracts, through their public API only, about inputs made by gate/hostile.py. One line in, one
 * line out, fields separated by tabs. Run as a source file with the two modules on the class path.
 */
final class ContractRunner {

    private static final String ISSUER = "spiffe://identivyr.lab/approval-authority";
    private static final String EXECUTOR = "spiffe://identivyr.lab/executor/kubernetes";

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("rules")) {
            rules();
            verification();
            return;
        }
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        for (String line = in.readLine(); line != null; line = in.readLine()) {
            String[] f = line.split("\t", -1);
            String answer;
            try {
                answer = f[0].equals("document") ? document(bytes(f[2])) : grant(f[2], Long.parseLong(f[3]), f[4], bytes(f[5]));
            } catch (RuntimeException e) {
                // Never expected: a refusal has its own exception.
                answer = "FAILED " + e.getClass().getSimpleName();
            }
            System.out.println(f[1] + "\t" + answer);
        }
    }

    private static byte[] bytes(String base64) {
        return Base64.getDecoder().decode(base64);
    }

    private static String document(byte[] document) {
        try {
            return "ACCEPTED " + RoleBindingDeletion.parse(document).digest();
        } catch (IllegalArgumentException e) {
            return "REFUSED";
        }
    }

    private static String grant(String publicKey, long now, String token, byte[] document) throws Exception {
        PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(bytes(publicKey)));
        RoleBindingDeletion operation;
        try {
            operation = RoleBindingDeletion.parse(document);
        } catch (IllegalArgumentException e) {
            return "DOCUMENT_REFUSED";
        }
        try {
            new GrantVerifier(ISSUER, EXECUTOR, Map.of("grant-1", key), Clock.fixed(Instant.ofEpochSecond(now), ZoneOffset.UTC),
                    Duration.ofSeconds(10)).verify(token, operation);
            return "ACCEPTED";
        } catch (GrantRejectedException e) {
            return e.reason().name();
        }
    }

    /** The merged transition rules, for gate/model.py: read from the code, never copied by hand. */
    private static void rules() {
        for (ExecutionState from : ExecutionState.values()) {
            for (ExecutionState to : ExecutionState.values()) {
                if (from.mayBecome(to)) {
                    System.out.println("move\t" + from + "\t" + to);
                }
            }
            System.out.println("restart\t" + from + "\t" + from.afterRestart());
            System.out.println("next\t" + from + "\t" + ExecutionState.next(Optional.of(from), 1, 3));
            System.out.println("report\t" + from + "\t" + from.outcome().map(Enum::name).orElse("-"));
        }
        System.out.println("next\t-\t" + ExecutionState.next(Optional.empty(), 0, 3));
        for (AttemptOutcome to : AttemptOutcome.values()) {
            System.out.println("concludes\t" + to + "\t" + to.concludes());
            for (AttemptOutcome from : AttemptOutcome.values()) {
                if (to.mayReplace(from)) {
                    System.out.println("replace\t" + from + "\t" + to);
                }
            }
        }
        RoleBindingDeletion operation = new RoleBindingDeletion(java.util.UUID.randomUUID(), "requester", EXECUTOR, "G03", "gate",
                "cluster", "ns", "name", "uid", RoleBindingDeletion.RoleKind.ROLE, "role", "ci", "robot",
                Instant.ofEpochSecond(1), Instant.ofEpochSecond(2));
        System.out.println("check\tabsent\t" + check(operation, "cluster", null));
        System.out.println("check\tsame\t" + check(operation, "cluster", "uid"));
        System.out.println("check\treplaced\t" + check(operation, "cluster", "other"));
        System.out.println("check\tother-cluster\t" + check(operation, "elsewhere", "uid"));
        System.out.println("check\tother-cluster-absent\t" + check(operation, "elsewhere", null));
    }

    /** VerificationResult for all 27 combinations, in the order of its conditions. */
    private static void verification() {
        Instant now = Instant.ofEpochSecond(1);
        VerificationResult.Condition[] conditions = VerificationResult.Condition.values();
        for (VerificationResult.Status a : VerificationResult.Status.values()) {
            for (VerificationResult.Status b : VerificationResult.Status.values()) {
                for (VerificationResult.Status c : VerificationResult.Status.values()) {
                    System.out.println("verify\t" + a + "\t" + b + "\t" + c + "\t" + VerificationResult.of(now, List.of(
                            new VerificationResult.Evidence(conditions[0], a, now), new VerificationResult.Evidence(conditions[1], b, now),
                            new VerificationResult.Evidence(conditions[2], c, now))).outcome());
                }
            }
        }
    }

    private static String check(RoleBindingDeletion operation, String cluster, String uid) {
        return PreconditionCheck.evaluate(operation, cluster, Optional.ofNullable(uid).map(u -> new ObservedRoleBinding(cluster, "ns",
                "name", u, "1", "rbac.authorization.k8s.io", "Role", "role",
                List.of(new ObservedRoleBinding.Subject("", "ServiceAccount", "ci", "robot"))))).getClass().getSimpleName();
    }
}
