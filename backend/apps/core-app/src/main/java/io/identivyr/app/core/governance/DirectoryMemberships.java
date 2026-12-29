package io.identivyr.app.core.governance;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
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
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The evaluator of M2-8 behind G04, on the facts that were already loaded for the rules: same session, same instant. It
 * passes the answers on as they are. A question that exceeds a bound has no answer: it is UNKNOWN with the bound as its reason. What a connector before 0.2.0 read is UNKNOWN there, and stays not evaluable here.
 */
final class DirectoryMemberships implements Memberships {

    /** @param evaluator none if no subtree of the directory is configured: then nothing can be said about its groups */
    private record Directory(DirectoryFacts facts, Optional<DirectoryMembershipEvaluator> evaluator, EvaluationProvenance provenance, DirectoryMembers members) {
    }

    /** So many questions, each as long as one may be, are the most that is spent on a directory: a minute or two, not hours. */
    private static final int QUESTIONS_AT_THE_BOUND = 1_000;

    private final Loaded loaded;
    private final int maxSteps;
    /** Built at the first question: a directory without a privileged group costs nothing. */
    private final Map<String, Directory> directories = new HashMap<>();

    /** The groups that nothing more is asked about, each with the limit that a question about it exceeded. */
    private final Map<EntityRef, String> unanswered = new HashMap<>();
    /** What is left for all the questions about a directory together. */
    private final Map<String, Work> work = new HashMap<>();
    private final long maxTotalSteps;

    DirectoryMemberships(Loaded loaded, int maxSteps) {
        this(loaded, maxSteps, (long) maxSteps * QUESTIONS_AT_THE_BOUND);
    }

    /** @param maxTotalSteps how many memberships all the questions about one directory may look at; after that there is no answer */
    DirectoryMemberships(Loaded loaded, int maxSteps, long maxTotalSteps) {
        this.loaded = loaded;
        this.maxSteps = maxSteps;
        this.maxTotalSteps = maxTotalSteps;
    }

    /** The directories with a group whose members could not all be established, and the limits. */
    SortedMap<String, SortedSet<String>> unanswered() {
        SortedMap<String, SortedSet<String>> out = new TreeMap<>();
        unanswered.forEach((group, limit) -> out.computeIfAbsent(group.source(), k -> new TreeSet<>()).add(limit));
        return out;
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
        if (d.evaluator().isEmpty()) {
            return unknown(query, d, Reason.of("no-configured-subtree"));
        }
        if (!unanswered.containsKey(group)) {
            try {
                return d.evaluator().get().evaluate(query, d.facts(), d.provenance(),
                        work.computeIfAbsent(group.source(), k -> Work.atMost(maxTotalSteps)));
            } catch (EvaluationRefusedException e) {
                // Asking the next account would cost as much, and end in the same way.
                unanswered.put(group, e.bound());
            } catch (Work.ExhaustedException e) {
                unanswered.put(group, "directory-max-total-steps");
            }
        }
        return unknown(query, d, new Reason("membership-over-bound", unanswered.get(group)));
    }

    private static AccessResult unknown(AccessQuery query, Directory d, Reason why) {
        return new AccessResult.Unknown(query, AccessResult.Layer.L1, Set.of(why), Set.of(), d.provenance());
    }

    @Override
    public Collection<EntityRef> members(EntityRef group) {
        return directory(group).members().of(group);
    }
}
