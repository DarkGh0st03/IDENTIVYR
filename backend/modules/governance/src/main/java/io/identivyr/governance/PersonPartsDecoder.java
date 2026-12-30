package io.identivyr.governance;

import io.identivyr.access.EntityRef;
import io.identivyr.governance.Declarations.GroupName;
import io.identivyr.governance.Declarations.IncompatibleGroups;
import io.identivyr.governance.Declarations.Member;
import io.identivyr.governance.Declarations.Name;
import io.identivyr.governance.Declarations.PersonParts;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;

/** The two optional parts that switch on G06 and G07 (ADR-051 points 17 and 18), read as strictly as the rest. */
final class PersonPartsDecoder {

    static final String ACCOUNTS = "accountsWithoutPerson";
    static final String GROUPS = "incompatibleGroups";
    /** Every pair is judged for every person: a document must not be able to multiply the work without a limit. */
    static final int MAX_PAIRS = 64;

    private PersonPartsDecoder() {
    }

    /** The parts that the document has, among the keys it may have. */
    static List<String> given(Object tree) {
        return tree instanceof Map<?, ?> m ? List.of(ACCOUNTS, GROUPS).stream().filter(m::containsKey).toList() : List.of();
    }

    static PersonParts decode(Map<String, Object> root, Set<String> directories, Map<Name, EntityRef> owners) {
        return new PersonParts(root.containsKey(ACCOUNTS) ? Optional.of(accounts(root, directories, owners)) : Optional.empty(),
                root.containsKey(GROUPS) ? Optional.of(groups(root, directories)) : Optional.empty());
    }

    private static SortedMap<String, Set<Member>> accounts(Map<String, Object> root, Set<String> directories, Map<Name, EntityRef> owners) {
        SortedMap<String, Set<Member>> out = new TreeMap<>();
        DeclarationDecoder.each(root, ACCOUNTS, (item, at) -> {
            Map<String, Object> o = DeclarationDecoder.object(item, at, "source", "allowed");
            String source = DeclarationDecoder.member(o, directories, at);
            Set<Member> allowed = new HashSet<>();
            Set<String> names = new HashSet<>();
            Set<String> ids = new HashSet<>();
            DeclarationDecoder.each(o, "allowed", at, (a, where) -> {
                boolean identified = a instanceof Map<?, ?> given && given.containsKey("id");
                Map<String, Object> f = identified ? DeclarationDecoder.object(a, where, "name", "id", "reason", "approvedBy")
                        : DeclarationDecoder.object(a, where, "name", "reason", "approvedBy");
                String name = DeclarationDecoder.name(f, true, where);
                String id = identified ? DeclarationDecoder.guid(f, "id", where) : null;
                DeclarationDecoder.text(f, "reason", where);
                DeclarationDecoder.text(f, "approvedBy", where);
                DeclarationDecoder.once(names.add(name) ? null : name, where);
                DeclarationDecoder.once(id == null || ids.add(id) ? null : id, where);
                if (owners.containsKey(new Name(source, Declarations.USER, "", name))) {
                    // Somebody answers for it, or nobody has to: only the author knows which is meant.
                    throw DeclarationDecoder.invalid("account-declared-twice", where);
                }
                allowed.add(new Member(Declarations.USER, name, id));
            });
            DeclarationDecoder.once(out.put(source, Set.copyOf(allowed)), at);
        });
        return out;
    }

    private static List<IncompatibleGroups> groups(Map<String, Object> root, Set<String> directories) {
        List<IncompatibleGroups> out = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        Set<Set<GroupName>> pairs = new HashSet<>();
        DeclarationDecoder.each(root, GROUPS, (item, at) -> {
            Map<String, Object> o = DeclarationDecoder.object(item, at, "id", "groups", "reason", "approvedBy");
            String id = DeclarationDecoder.text(o, "id", at);
            DeclarationDecoder.text(o, "reason", at);
            DeclarationDecoder.text(o, "approvedBy", at);
            List<GroupName> groups = new ArrayList<>();
            DeclarationDecoder.each(o, "groups", at, (g, where) -> {
                Map<String, Object> f = DeclarationDecoder.object(g, where, "source", "name");
                GroupName name = new GroupName(DeclarationDecoder.member(f, directories, where), DeclarationDecoder.name(f, true, where));
                DeclarationDecoder.once(groups.contains(name) ? name : null, where);
                groups.add(name);
            });
            if (groups.size() != 2) {
                throw DeclarationDecoder.invalid("not-a-pair", at + ".groups");
            }
            DeclarationDecoder.once(ids.add(id) ? null : id, at);
            DeclarationDecoder.once(pairs.add(Set.copyOf(groups)) ? null : id, at);
            if (out.size() == MAX_PAIRS) {
                throw DeclarationDecoder.invalid("too-many-pairs", at);
            }
            out.add(IncompatibleGroups.of(id, groups.get(0), groups.get(1)));
        });
        return out;
    }
}
