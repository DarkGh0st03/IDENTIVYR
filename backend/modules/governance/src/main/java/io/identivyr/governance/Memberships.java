package io.identivyr.governance;

import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import java.util.Collection;

/**
 * The directory evaluator as G04 needs it (ADR-051 §4). The core connects it to the evaluator of M2-8, over the same
 * session as the facts: an answer from another evaluation is refused.
 */
public interface Memberships {

    /** The only question G04 asks. */
    Action MEMBER = new Action("member");

    /**
     * Whether the principal is a member of the group, directly or through other groups: an answer at layer L1 to the
     * action {@link #MEMBER}, with {@code principal} as subject and {@code group} as resource.
     */
    AccessResult membership(EntityRef principal, EntityRef group);

    /**
     * Everything the evidence names as a member of the group, directly or through other groups, groups included and
     * <b>whether or not the object itself was observed</b>. It is what shows a member outside the subtrees that are
     * read: nobody could ask about it. All of them belong to the source of the group.
     */
    Collection<EntityRef> members(EntityRef group);
}
