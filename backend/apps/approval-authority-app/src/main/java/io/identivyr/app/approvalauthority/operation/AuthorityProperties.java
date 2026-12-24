package io.identivyr.app.approvalauthority.operation;

import io.identivyr.approval.ExecutionGrant;
import io.identivyr.platform.security.ServiceIdentity;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * What the authority may grant (ADR-052). It is the authority's own configuration: nothing the core sends can widen it.
 * Every value is checked at start.
 *
 * @param identity the authority's service identity, the {@code iss} of its grants
 * @param signingKeyId {@code kid} of the grants
 * @param signingKeyFile the Ed25519 private key, PKCS#8 PEM, readable by the authority's user only
 * @param targets the clusters on which it may grant, and the one executor for each
 * @param protectedNamespaces namespaces in which nothing is ever granted. A text that cannot be a namespace stops the start:
 *     it would protect nothing. A valid name that is not the intended one cannot be told apart
 * @param maxOperationLifetime the longest time between now and an operation's {@code expiresAt}, at submission
 * @param approvalValidity how long an approval can be used, at most
 * @param grantLifetime of each grant, at most 60 seconds
 * @param maxAttempts grants per operation
 * @param people the people who may request and approve, each with every account of theirs (subjects of the identity
 *     provider). Only an account declared here approves, and only what an account of another declared person requested:
 *     the authority cannot find out who is behind an account. Nobody declared, nothing approved
 * @param maxOpenOperations operations waiting for people at the same time, each for at least an hour, so that a hostile core
 *     cannot fill the list
 */
@ConfigurationProperties("identivyr.authority")
public record AuthorityProperties(
        String identity,
        String signingKeyId,
        Path signingKeyFile,
        List<ExecutionTarget> targets,
        Set<String> protectedNamespaces,
        Duration maxOperationLifetime,
        Duration approvalValidity,
        Duration grantLifetime,
        Integer maxAttempts,
        Integer maxOpenOperations,
        List<Set<String>> people) {

    /** Protected whatever the configuration says. */
    static final Set<String> ALWAYS_PROTECTED = Set.of("kube-system", "kube-public", "kube-node-lease");

    private static final Pattern NAMESPACE = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");

    /** One cluster, under the name of its source system, and the only executor that acts on it. */
    public record ExecutionTarget(String source, String clusterUid, String executor) {
    }

    public AuthorityProperties {
        try {
            ServiceIdentity.require(identity);
        } catch (IllegalArgumentException e) {
            throw invalid("identity", "must be a service identity");
        }
        if (signingKeyId == null || signingKeyId.isBlank() || signingKeyFile == null) {
            throw invalid("signing-key-id/signing-key-file", "are required");
        }
        targets = targets == null ? List.of() : List.copyOf(targets);
        Set<String> sources = new HashSet<>();
        for (ExecutionTarget t : targets) {
            if (t.source() == null || t.source().isBlank() || t.clusterUid() == null || t.clusterUid().isBlank()) {
                throw invalid("targets", "need a source and a cluster-uid");
            }
            try {
                ServiceIdentity.require(t.executor());
            } catch (IllegalArgumentException e) {
                throw invalid("targets.executor", "must be a service identity");
            }
            if (!sources.add(t.source())) {
                throw invalid("targets", "name a source twice");
            }
        }
        if (protectedNamespaces != null
                && (protectedNamespaces.isEmpty() || !protectedNamespaces.stream().allMatch(n -> NAMESPACE.matcher(n).matches()))) {
            throw invalid("protected-namespaces", "must list names of namespaces, or be left out");
        }
        Set<String> all = new HashSet<>(ALWAYS_PROTECTED);
        all.addAll(protectedNamespaces == null ? Set.of() : protectedNamespaces);
        protectedNamespaces = Set.copyOf(all);
        maxOperationLifetime = within(maxOperationLifetime, Duration.ofHours(24), Duration.ofDays(7), "max-operation-lifetime");
        approvalValidity = within(approvalValidity, Duration.ofHours(1), Duration.ofHours(24), "approval-validity");
        grantLifetime = within(grantLifetime, Duration.ofSeconds(60), ExecutionGrant.MAX_LIFETIME, "grant-lifetime");
        maxAttempts = within(maxAttempts, 3, ExecutionGrant.MAX_ATTEMPTS, "max-attempts");
        maxOpenOperations = within(maxOpenOperations, 100, 1000, "max-open-operations");
        people = people == null ? List.of() : people.stream().map(Set::copyOf).toList();
        Set<String> accounts = new HashSet<>();
        for (Set<String> person : people) {
            if (person.isEmpty() || person.stream().anyMatch(a -> a.isBlank() || !a.equals(a.strip()))) {
                throw invalid("people", "need at least one account each");
            }
            if (!person.stream().allMatch(accounts::add)) {
                throw invalid("people", "name an account under two people");
            }
        }
    }

    /** Why this account cannot approve what the other one requested; empty only if they are accounts of two declared people. */
    Optional<Refusal.Reason> cannotApprove(String approver, String requester) {
        Optional<Set<String>> person = person(approver);
        if (approver.equals(requester) || person.isPresent() && person.get().contains(requester)) {
            return Optional.of(Refusal.Reason.SELF_APPROVAL);
        }
        return person.isPresent() && person(requester).isPresent() ? Optional.empty() : Optional.of(Refusal.Reason.UNDECLARED_ACCOUNT);
    }

    private Optional<Set<String>> person(String account) {
        return people.stream().filter(accounts -> accounts.contains(account)).findFirst();
    }

    private static Duration within(Duration value, Duration byDefault, Duration max, String name) {
        Duration v = value == null ? byDefault : value;
        if (v.compareTo(Duration.ofSeconds(1)) < 0 || v.compareTo(max) > 0) {
            throw invalid(name, "must be between 1 second and " + max);
        }
        return v;
    }

    private static int within(Integer value, int byDefault, int max, String name) {
        int v = value == null ? byDefault : value;
        if (v < 1 || v > max) {
            throw invalid(name, "must be between 1 and " + max);
        }
        return v;
    }

    private static IllegalArgumentException invalid(String name, String reason) {
        return new IllegalArgumentException("identivyr.authority." + name + " " + reason);
    }
}
