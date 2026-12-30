package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * The groups that the declarations call privileged (FR-054), for the {@code privileged-report} command to read without
 * touching governance. It exposes what {@code privilegedGroups()} holds, and the same name folding and admission that
 * rule G04 uses, through a public surface: the command and the directory reader list the members themselves.
 *
 * <p>It judges nothing and reads nothing from the directory. A group it names may be absent or not current on the
 * cluster; that is the reader's to say, before its list. Without any declared group {@link #none()} is true, and the
 * report says so rather than answering "nobody".
 */
public final class PrivilegedGroups {

    /** One declared privileged group: its source and its name folded as G04 folds it. */
    public record Group(String source, String foldedName) {
    }

    /** A member the declaration names and admits, as it is written: by native id, or by login name when the id is absent. */
    public record Admitted(String type, String name, String id) {
    }

    private final Declarations declarations;
    private final List<Group> groups;

    public PrivilegedGroups(Declarations declarations) {
        this.declarations = declarations;
        List<Group> list = new ArrayList<>();
        declarations.privilegedGroups().keySet().forEach(name -> list.add(new Group(name.source(), name.name())));
        this.groups = List.copyOf(list);
    }

    /** Every declared privileged group, in the order of the declarations. */
    public List<Group> groups() {
        return groups;
    }

    /** No group is declared privileged: the report says so, not "nobody". */
    public boolean none() {
        return groups.isEmpty();
    }

    /** The declared privileged group an observed group matches, by source and by folded name, or empty. */
    public Optional<Group> match(String source, String rawName) {
        String folded = declarations.fold(source, rawName);
        return groups.stream().filter(g -> g.source().equals(source) && g.foldedName().equals(folded)).findFirst();
    }

    /** Whether the declaration of this group admits the member; an admitted member is privileged all the same, and is listed. */
    public boolean admits(Group group, EntityRef member, String memberName) {
        return declarations.admitted(new Declarations.GroupName(group.source(), group.foldedName()), member, memberName);
    }

    /** The members the declaration names for a group: to say which named member nobody observed. */
    public List<Admitted> named(Group group) {
        List<Admitted> out = new ArrayList<>();
        declarations.privilegedGroups().getOrDefault(new Declarations.GroupName(group.source(), group.foldedName()), java.util.Set.of())
                .forEach(m -> out.add(new Admitted(m.type(), m.name(), m.id())));
        return List.copyOf(out);
    }
}
