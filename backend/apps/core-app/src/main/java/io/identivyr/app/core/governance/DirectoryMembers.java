package io.identivyr.app.core.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.app.core.access.SourceLoader.SourceFacts;
import io.identivyr.governance.Declarations;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.RelationshipState;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Everything a directory names as a member of a group: the {@code members} half of
 * {@link io.identivyr.governance.Memberships}. The other half, who is definitively a member, is the evaluator of M2-8
 * ({@link DirectoryMemberships}).
 *
 * <p>A membership that a complete reading no longer found is not one. Every other membership counts, however doubtful:
 * here a doubt must keep the control from looking healthy.
 */
public final class DirectoryMembers {

    private static final Set<String> MEMBERSHIPS = Set.of("ad.member-of", "ad.primary-group");

    private final Map<EntityRef, List<EntityRef>> direct = new HashMap<>();

    public DirectoryMembers(SourceFacts directory) {
        for (RelationshipState r : directory.relationships()) {
            if (MEMBERSHIPS.contains(r.type()) && r.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN) {
                direct.computeIfAbsent(new EntityRef(r.source(), r.to().type(), r.to().nativeId()), k -> new ArrayList<>())
                        .add(new EntityRef(r.source(), r.from().type(), r.from().nativeId()));
            }
        }
    }

    /** Directly or through other groups; groups included, and the group itself only if it is in a cycle. */
    public Set<EntityRef> of(EntityRef group) {
        Set<EntityRef> found = new LinkedHashSet<>();
        Deque<EntityRef> todo = new ArrayDeque<>(List.of(group));
        while (!todo.isEmpty()) {
            for (EntityRef member : direct.getOrDefault(todo.remove(), List.of())) {
                if (found.add(member) && member.type().equals(Declarations.GROUP)) {
                    todo.add(member);
                }
            }
        }
        return found;
    }
}
