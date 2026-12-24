package io.identivyr.access.postgresql;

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
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Who can have a privilege in a cluster (M2-9, ADR-055 part A): every role that was observed, the predefined ones included,
 * every role that a grant, a membership or an owner names although it was not observed, and PUBLIC, which has a type of
 * its own. PostgreSQL knows no subject but its roles, so a complete and current list of them leaves nobody out.
 */
public final class PostgresqlSubjects implements SubjectCatalog<PostgresqlFacts> {

    private final EvaluationProvenance provenance;

    public PostgresqlSubjects(SourceState source, EvaluationContext context) {
        this.provenance = PostgresqlEvaluator.provenance(context, source.source());
    }

    @Override
    public Collection<Candidate> candidates(PostgresqlFacts facts) {
        List<Candidate> out = new ArrayList<>(List.of(Candidate.of(PostgresqlRequest.everybody(facts.source()), provenance)));
        for (String oid : facts.roles()) {
            EntityRef role = new EntityRef(facts.source(), PostgresqlFacts.ROLE, oid);
            out.add(PostgresqlRequest.answersFor(role) ? Candidate.of(role, provenance)
                    : Candidate.notEvaluable(role, provenance, new Reason("subject-not-evaluable", PostgresqlFacts.ROLE)));
        }
        return out;
    }

    @Override
    public Collection<Candidate> unlisted(PostgresqlFacts facts) {
        return List.of();
    }

    @Override
    public Set<Reason> gaps(PostgresqlFacts facts) {
        return DependencySet.resolve(new DependencyRequest(Map.of(facts.source(), Set.of(new EntryKey(PostgresqlFacts.CLUSTER, Kind.OBJECT,
                PostgresqlFacts.ROLE)))), facts.entries()).omissions();
    }
}
