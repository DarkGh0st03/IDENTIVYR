package io.identivyr.access.kubernetes;

import io.identivyr.access.DependencyRequest;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.inverse.Candidate;
import io.identivyr.access.inverse.SubjectCatalog;
import io.identivyr.access.kubernetes.KubernetesFacts.SubjectItem;
import io.identivyr.access.kubernetes.KubernetesUser.ServiceAccount;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * Who can make a request to a cluster (M2-9, ADR-055 part A): every ServiceAccount that was observed, and every user, group and
 * ServiceAccount that a binding names, in whatever namespace. The authenticator admits users that no object shows, so the
 * set of the subjects is never known to be complete.
 *
 * <p>A group is a line of its own, not its members. It is asked for as somebody who is in this group, in the groups that
 * follow from it, and in no other: what the answer finds, every member has; what it does not find, the group does not give.
 * That somebody has an invented name, which appears in the evidence of the answer and in no binding.
 *
 * <p>The groups of a user are not observed, so a user is never DENIED. No hypothesis about them is made here.
 */
public final class KubernetesSubjects implements SubjectCatalog<KubernetesFacts> {

    private static final String ACCOUNT = "system:serviceaccount:";
    private static final String ACCOUNTS = "system:serviceaccounts";
    private static final String NAMESPACE = "namespace:";
    static final String MEMBER = "identivyr-any-member";
    static final String NOT_OBSERVED = "service-account-not-observed";

    private final SourceState source;
    private final EvaluationContext context;

    public KubernetesSubjects(SourceState source, EvaluationContext context) {
        this.source = source;
        this.context = context;
    }

    @Override
    public Collection<Candidate> candidates(KubernetesFacts facts) {
        // The bindings name the same subjects many times over: of a large cluster, each of these would be a copy.
        Set<Candidate> out = new LinkedHashSet<>();
        String member = freeName(facts);
        facts.accounts().forEach(a -> out.add(account(facts, a)));
        facts.subjects().filter(s -> s.name() != null && !s.name().isBlank()).forEach(s -> out.add(switch (s.kind()) {
            case "Group" -> group(s.name(), member);
            case "ServiceAccount" -> account(facts, new ServiceAccount(s.namespace(), s.name()));
            default -> user(facts, s.name());
        }));
        return out;
    }

    private Candidate account(KubernetesFacts facts, ServiceAccount a) {
        return user(facts, ACCOUNT + a.namespace() + ":" + a.name());
    }

    private Candidate user(KubernetesFacts facts, String name) {
        EntityRef ref = ref(KubernetesRequest.USER, name);
        Optional<KubernetesUser> user = known(name);
        if (user.isEmpty()) {
            return Candidate.notEvaluable(ref, provenance(Optional.empty()), new Reason("subject-not-evaluable", "service-account-name"));
        }
        return user.get().account().filter(a -> !facts.observed(a)).isPresent()
                ? Candidate.of(ref, provenance(Optional.empty()), Reason.of(NOT_OBSERVED)) : Candidate.of(ref, provenance(Optional.empty()));
    }

    /** The API server gives some groups by its own rules, and to nobody else: their member is one of those it gives them to. */
    private Candidate group(String name, String member) {
        EntityRef ref = ref(KubernetesRequest.GROUP, name);
        if (name.equals("system:unauthenticated")) {
            return Candidate.askedAs(ref, ref(KubernetesRequest.USER, "system:anonymous"), provenance(Optional.empty()));
        }
        if (name.equals(ACCOUNTS) || name.startsWith(ACCOUNTS + ":")) {
            String asked = ACCOUNT + (name.equals(ACCOUNTS) ? member : name.substring(ACCOUNTS.length() + 1)) + ":" + member;
            return known(asked).isPresent() ? Candidate.askedAs(ref, ref(KubernetesRequest.USER, asked), provenance(Optional.empty()))
                    : Candidate.notEvaluable(ref, provenance(Optional.empty()), new Reason("subject-not-evaluable", "service-account-group"));
        }
        return Candidate.askedAs(ref, ref(KubernetesRequest.USER, member), provenance(Optional.of(Set.of(name))));
    }

    private static Optional<KubernetesUser> known(String name) {
        try {
            return Optional.of(KubernetesUser.of(name));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** Somebody whom nothing names. Nobody observed their groups, so they can be in any, {@code system:masters} included. */
    @Override
    public Collection<Candidate> unlisted(KubernetesFacts facts) {
        return List.of(Candidate.of(ref(KubernetesRequest.USER, freeName(facts)), provenance(Optional.empty())));
    }

    /** A name that no binding gives anything to, as a user, as an account or as the group of the accounts of a namespace. */
    private static String freeName(KubernetesFacts facts) {
        Set<String> named = facts.subjects().map(SubjectItem::name).filter(n -> n != null).collect(Collectors.toSet());
        String name = MEMBER;
        for (int i = 1; taken(name, named); i++) {
            name = MEMBER + "-" + i;
        }
        return name;
    }

    private static boolean taken(String name, Set<String> named) {
        return named.stream().anyMatch(n -> n.equals(name) || n.startsWith("system:") && n.endsWith(":" + name));
    }

    @Override
    public Set<Reason> gaps(KubernetesFacts facts) {
        Set<String> partitions = new TreeSet<>(Set.of(KubernetesFacts.CLUSTER));
        source.configuredBoundary().forEach(e -> partitions.add(e.partition()));
        facts.entries().stream().map(e -> e.state().entry().partition()).filter(p -> p != null).forEach(partitions::add);
        Set<EntryKey> keys = new TreeSet<>();
        for (String p : partitions) {
            keys.add(new EntryKey(p, Kind.OBJECT, KubernetesFacts.BINDING_SUBJECT));
            keys.add(new EntryKey(p, Kind.RELATIONSHIP, KubernetesFacts.HAS_SUBJECT));
            if (p.startsWith(NAMESPACE)) {
                keys.add(new EntryKey(p, Kind.OBJECT, KubernetesFacts.SERVICE_ACCOUNT));
            }
        }
        Set<Reason> out = new TreeSet<>(DependencySet.resolve(new DependencyRequest(Map.of(facts.source(), keys)), facts.entries()).omissions());
        out.addAll(facts.unreadableSubjects());
        return out;
    }

    private EntityRef ref(String type, String name) {
        return new EntityRef(source.source(), type, name);
    }

    private EvaluationProvenance provenance(Optional<Set<String>> groups) {
        return KubernetesRbacEvaluator.provenance(context, source.source(), groups);
    }
}
