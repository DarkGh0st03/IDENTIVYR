package io.identivyr.app.core.governance;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.directory.DirectoryFacts;
import io.identivyr.access.directory.DirectoryMembershipEvaluator;
import io.identivyr.app.core.access.SourceLoader.Loaded;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.governance.Memberships;
import io.identivyr.observation.projection.ProjectionEvidence.EntryKey;
import java.util.Collection;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The evaluator of M2-8 behind G04, on the facts that were already loaded for the rules: same session, same instant. It
 * passes the answers on as they are. What a connector before 0.2.0 read is UNKNOWN there, and stays not evaluable here.
 */
final class DirectoryMemberships implements Memberships {

    /** @param evaluator none if no subtree of the directory is configured: then nothing can be said about its groups */
    private record Directory(DirectoryFacts facts, Optional<DirectoryMembershipEvaluator> evaluator, EvaluationProvenance provenance, DirectoryMembers members) {
    }

    private final Loaded loaded;
    private final int maxSteps;
    /** Built at the first question: a directory without a privileged group costs nothing. */
    private final Map<String, Directory> directories = new HashMap<>();

    DirectoryMemberships(Loaded loaded, int maxSteps) {
        this.loaded = loaded;
        this.maxSteps = maxSteps;
    }

    private Directory directory(EntityRef group) {
        return directories.computeIfAbsent(group.source(), source -> {
            SourceFacts s = loaded.sources().get(source);
            return new Directory(new DirectoryFacts(s.state(), s.objects(), s.relationships(), s.coverage()),
                    s.state().configuredBoundary().isEmpty() ? Optional.empty() : Optional.of(new DirectoryMembershipEvaluator(
                            s.state().configuredBoundary().stream().map(EntryKey::partition).toList(), maxSteps)),
                    DirectoryMembershipEvaluator.provenance(loaded.context(), source), new DirectoryMembers(s));
        });
    }

    @Override
    public AccessResult membership(EntityRef principal, EntityRef group) {
        Directory d = directory(group);
        AccessQuery query = DirectoryMembershipEvaluator.query(principal, group);
        return d.evaluator().isPresent() ? d.evaluator().get().evaluate(query, d.facts(), d.provenance())
                : new AccessResult.Unknown(query, AccessResult.Layer.L1, Set.of(Reason.of("no-configured-subtree")), Set.of(), d.provenance());
    }

    @Override
    public Collection<EntityRef> members(EntityRef group) {
        return directory(group).members().of(group);
    }
}
