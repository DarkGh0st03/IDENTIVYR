package io.identivyr.governance;

import io.identivyr.governance.Declarations.EntrustedGroup;
import io.identivyr.governance.Declarations.GroupName;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** The optional part that switches on G09 (ADR-051 point 23), read as strictly as the rest. */
final class MidpointPartDecoder {

    static final String GROUPS = "midpointGroups";
    /** Every group is judged for every account of its directory: a document must not be able to multiply the work without a limit. */
    static final int MAX_GROUPS = 64;

    private MidpointPartDecoder() {
    }

    /** @param otherSources those that the document gives another role */
    static List<EntrustedGroup> decode(Map<String, Object> root, Set<String> directories, Set<String> otherSources) {
        List<EntrustedGroup> out = new ArrayList<>();
        Set<GroupName> names = new HashSet<>();
        DeclarationDecoder.each(root, GROUPS, (item, at) -> {
            Map<String, Object> o = DeclarationDecoder.object(item, at, "group", "midpoint", "role", "reason", "approvedBy");
            Map<String, Object> g = DeclarationDecoder.object(o.get("group"), at + ".group", "source", "name");
            GroupName group = new GroupName(DeclarationDecoder.member(g, directories, at + ".group"), DeclarationDecoder.name(g, true, at + ".group"));
            String midpoint = DeclarationDecoder.text(o, "midpoint", at);
            if (otherSources.contains(midpoint)) {
                throw DeclarationDecoder.invalid("source-with-two-roles", at);
            }
            String role = DeclarationDecoder.guid(o, "role", at);
            DeclarationDecoder.text(o, "reason", at);
            DeclarationDecoder.text(o, "approvedBy", at);
            // Two roles for one group would need to say which of them has to give a member.
            DeclarationDecoder.once(names.add(group) ? null : group, at);
            if (out.size() == MAX_GROUPS) {
                throw DeclarationDecoder.invalid("too-many-groups", at);
            }
            out.add(new EntrustedGroup(group, midpoint, role));
        });
        return out;
    }
}
