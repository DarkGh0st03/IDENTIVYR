package io.identivyr.app.readplane.connector.kubernetes;

import io.identivyr.app.readplane.connector.kubernetes.Workload.Kind;
import io.identivyr.app.readplane.connector.kubernetes.Workload.Reference;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Which pods, jobs and replica sets of a namespace have to be listed, and which a workload that was read already
 * accounts for.
 *
 * <p>A pod changes its name and UID at each restart: all of them would fill the history with objects that say what
 * their controller says. One is left out only if the chain of its controllers, by UID, ends in a workload that was
 * read and runs as the same service account. If it cites something more than that workload, the workload says so.
 *
 * <p>The references to controllers are written by whoever makes the object, so {@link Workload} takes only the pairs
 * that Kubernetes makes. A pod that names a real replica set of its own service account is still left out.
 */
final class WorkloadChains {

    enum Outcome {
        /** The top of its chain says the same. */
        ACCOUNTED_FOR,
        LISTED,
        /** Its controller was not read, or cannot be used: nothing can be said. */
        NOT_KNOWN
    }

    private final Map<String, Workload> byUid = new HashMap<>();
    private final Set<String> repeated = new HashSet<>();
    private final Set<Kind> unread;
    private final Map<String, Account> accounts;
    private final Set<String> differing = new HashSet<>();
    private final Set<String> stillRunning = new HashSet<>();
    private final Set<String> mounting = new HashSet<>();

    /**
     * What admission takes from a service account for a pod that does not say it.
     *
     * @param pullSecrets copied into a pod that names none
     * @param mountsToken whether a token is mounted
     */
    record Account(Set<String> pullSecrets, boolean mountsToken) {
    }

    /**
     * @param unread the kinds whose list failed
     * @param accounts the service accounts that were read, by name
     */
    WorkloadChains(Collection<Workload> all, Set<Kind> unread, Map<String, Account> accounts) {
        this.unread = unread;
        this.accounts = accounts;
        for (Workload w : all) {
            if (!w.uid().isEmpty() && byUid.putIfAbsent(w.uid(), w) != null) {
                repeated.add(w.uid());
            }
        }
        for (Workload w : all) {
            if (!w.finished() && usable(w) && outcome(w) == Outcome.ACCOUNTED_FOR) {
                Workload top = top(w).orElseThrow();
                if (w.kind() == Kind.POD || w.kind() == Kind.JOB && !w.facts().containsKey("idle")) {
                    stillRunning.add(top.uid());
                }
                if (w.kind() == Kind.POD && citesMore(w, top)) {
                    differing.add(top.uid());
                }
                if (w.kind() == Kind.POD && w.facts().containsKey("account_volume") && !mounts(top)) {
                    mounting.add(top.uid());
                }
            }
        }
    }

    boolean repeated(Workload w) {
        return repeated.contains(w.uid());
    }

    /** True if a pod that this workload accounts for cites something that the workload does not. */
    boolean podsDiffer(Workload w) {
        return differing.contains(w.uid());
    }

    /** True if a pod that this workload accounts for has a token that a pod made now would not get, or perhaps not. */
    boolean podsMountToken(Workload w) {
        return mounting.contains(w.uid());
    }

    /**
     * True if something that this workload accounts for runs, whatever the workload itself asks for now: a cron job that is
     * suspended does not stop the jobs that it started, and the pods of a deployment set to zero take time to end.
     */
    boolean stillRuns(Workload w) {
        return stillRunning.contains(w.uid());
    }

    Outcome outcome(Workload w) {
        Optional<Workload> top = top(w);
        if (top.isEmpty()) {
            return Outcome.NOT_KNOWN;
        }
        if (top.get() == w || !w.finished() && !w.account().equals(top.get().account())) {
            return Outcome.LISTED;
        }
        return Outcome.ACCOUNTED_FOR;
    }

    /** The last workload of the chain, itself if it has no controller that was read; empty if that cannot be known. */
    private Optional<Workload> top(Workload w) {
        Workload at = w;
        // It ends: the pairs of kinds that Workload takes have no cycle.
        while (at.owner().isPresent() && at.owner().get().kind().isPresent()) {
            Workload.Owner owner = at.owner().get();
            Kind kind = owner.kind().get();
            if (unread.contains(kind)) {
                return Optional.empty();
            }
            Workload next = byUid.get(owner.uid());
            if (next == null || next.kind() != kind) {
                break;
            }
            if (!usable(next)) {
                return Optional.empty();
            }
            at = next;
        }
        return Optional.of(at);
    }

    private boolean usable(Workload w) {
        return w.problem().isEmpty() && !repeated.contains(w.uid());
    }

    /** Whether a pod made now from this template surely gets a token for the API server. */
    private boolean mounts(Workload template) {
        if (template.facts().containsKey("account_volume")) {
            return true;
        }
        if (template.isRevision()) {
            return false;
        }
        String automount = template.facts().get("automount");
        if (automount != null) {
            return Boolean.parseBoolean(automount);
        }
        Account account = accounts.get(template.account());
        return account != null && account.mountsToken();
    }

    private boolean citesMore(Workload pod, Workload top) {
        if (pod.citationProblem().isPresent()) {
            return true;
        }
        Set<String> expected = new HashSet<>();
        for (Reference r : top.references()) {
            expected.add(r.kind() + "/" + r.name());
            if (top.kind() == Kind.STATEFUL_SET && r.kind().equals(Workload.CLAIM_TEMPLATE)) {
                expected.add(Workload.CLAIM + "/" + r.name() + "-" + pod.name());
            }
        }
        Account account = accounts.get(pod.account());
        Set<String> pulls = account == null ? Set.of() : account.pullSecrets();
        for (Reference r : pod.references()) {
            boolean copied = r.ways().equals(Set.of("image-pull")) && pulls.contains(r.name());
            if (!copied && !expected.contains(r.kind() + "/" + r.name())) {
                return true;
            }
        }
        return false;
    }
}
