package io.identivyr.access.directory;

import io.identivyr.access.DependencyRequest;
import io.identivyr.access.DependencySet;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.inverse.Candidate;
import io.identivyr.access.inverse.SubjectCatalog;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.SourceState;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import io.identivyr.observation.projection.ProjectionEvidence.Kind;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Who can be a member of a group (M2-9, ADR-055 part A): every account and group that was observed, and every member that a list
 * names although the object itself was not observed. A principal of another domain or a contact stays in the list as UNKNOWN.
 *
 * <p>Nobody can say that an account outside the subtrees that were read does not have the group as its primary group, because
 * no member list shows it. So the set of the members of a group is never known to be complete.
 */
public final class DirectorySubjects implements SubjectCatalog<DirectoryFacts> {

    private static final String ID = "00000000-0000-0000-0000-0000%08x";

    private final Set<String> subtrees = new TreeSet<>();
    private final EvaluationProvenance provenance;

    public DirectorySubjects(SourceState source, EvaluationContext context) {
        source.configuredBoundary().forEach(e -> subtrees.add(e.partition()));
        this.provenance = DirectoryMembershipEvaluator.provenance(context, source.source());
    }

    @Override
    public Collection<Candidate> candidates(DirectoryFacts facts) {
        return facts.principals().stream().map(p -> DirectoryMembershipEvaluator.answersFor(p) ? Candidate.of(p, provenance)
                : Candidate.notEvaluable(p, provenance, new Reason("subject-type-not-evaluable", p.type()))).toList();
    }

    /** An account. For a group that nobody observed the evaluator gives the same answer. */
    @Override
    public Collection<Candidate> unlisted(DirectoryFacts facts) {
        long n = 0;
        while (facts.knows(ID.formatted(n))) {
            n++;
        }
        return List.of(Candidate.of(new EntityRef(facts.source(), DirectoryFacts.USER, ID.formatted(n)), provenance));
    }

    @Override
    public Set<Reason> gaps(DirectoryFacts facts) {
        Set<EntryKey> keys = new TreeSet<>();
        for (String s : subtrees) {
            List.of(DirectoryFacts.USER, DirectoryFacts.COMPUTER, DirectoryFacts.GROUP).forEach(t -> keys.add(new EntryKey(s, Kind.OBJECT, t)));
        }
        Set<Reason> gaps = new HashSet<>(DependencySet.resolve(new DependencyRequest(Map.of(facts.source(), keys)), facts.entries()).omissions());
        // A connector that took a denied read for an absence can have missed an account and said nothing.
        keys.stream().filter(facts::superseded).forEach(k -> gaps.add(new Reason(ConnectorVersion.SUPERSEDED,
                facts.source() + "/" + k.partition() + "/" + k.type())));
        return gaps;
    }
}
