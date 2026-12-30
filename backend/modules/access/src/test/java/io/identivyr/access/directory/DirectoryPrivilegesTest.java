package io.identivyr.access.directory;

import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.access.EntityRef;
import io.identivyr.access.Work;
import io.identivyr.access.directory.DirectoryPrivileges.Declared;
import io.identivyr.access.directory.DirectoryPrivileges.Report;
import io.identivyr.access.directory.DirectoryPrivileges.Row;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.IdentityConfidence;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** The declared privileged groups' members: direct, nested and by primary group; admitted marked; what goes to missing. */
class DirectoryPrivilegesTest {

    private static final String T = "ou=corp";

    private static Declared declared(Set<String> groups, Set<String> admitted) {
        return new Declared() {
            @Override
            public Optional<String> match(String groupSamName) {
                return groups.contains(groupSamName) ? Optional.of(groupSamName) : Optional.empty();
            }

            @Override
            public boolean admits(String declaredKey, EntityRef principal, String principalName) {
                return admitted.contains(principalName);
            }

            @Override
            public Collection<String> all() {
                return groups;
            }
        };
    }

    private static Report run(DirectoryWorld w, Declared declared) {
        SourceState source = DirectoryWorld.source(IdentityConfidence.CONFIRMED, w.coverage.keySet());
        return new DirectoryPrivileges().of(w.objects.values(), w.facts(), source, DirectoryWorld.CONTEXT, declared, Work.atMost(1_000_000));
    }

    private static DirectoryWorld world() {
        DirectoryWorld w = new DirectoryWorld();
        w.object("ad.group", "admins", T, Applicability.CONTEMPORARY, Map.of("sam_account_name", "admins", "group_scope", "global", "security_enabled", "true"));
        w.account("ad.user", "alice", T);
        w.cover(T, io.identivyr.observation.projection.Projection.EntryResult.COMPLETE_ELIGIBLE);
        return w;
    }

    private static List<String> members(Report r) {
        return r.rows().stream().map(Row::subjectName).sorted().toList();
    }

    @Test
    void aDirectMemberIsAListedPrivilege() {
        DirectoryWorld w = world();
        w.member("ad.user", "alice", "admins", T, Applicability.CONTEMPORARY);
        Report r = run(w, declared(Set.of("admins"), Set.of()));
        assertThat(members(r)).containsExactly("alice");
        Row row = r.rows().get(0);
        assertThat(row.groupName()).isEqualTo("admins");
        assertThat(row.certain()).isTrue();
        assertThat(row.admitted()).isFalse();
        assertThat(row.canEnter()).isTrue();
    }

    @Test
    void aNestedMemberIsListed() {
        DirectoryWorld w = world();
        w.object("ad.group", "ops", T, Applicability.CONTEMPORARY, Map.of("sam_account_name", "ops", "group_scope", "global", "security_enabled", "true"));
        w.account("ad.user", "bob", T);
        w.member("ad.group", "ops", "admins", T, Applicability.CONTEMPORARY); // ops is a member of admins
        w.member("ad.user", "bob", "ops", T, Applicability.CONTEMPORARY); // bob through ops
        assertThat(members(run(w, declared(Set.of("admins"), Set.of())))).contains("bob");
    }

    @Test
    void aMemberByPrimaryGroupIsListed() {
        DirectoryWorld w = world();
        w.account("ad.user", "carol", T);
        w.primary("ad.user", "carol", "admins", T, Applicability.CONTEMPORARY);
        assertThat(members(run(w, declared(Set.of("admins"), Set.of())))).contains("carol");
    }

    @Test
    void anAdmittedMemberIsMarked() {
        DirectoryWorld w = world();
        w.member("ad.user", "alice", "admins", T, Applicability.CONTEMPORARY);
        Row row = run(w, declared(Set.of("admins"), Set.of("alice"))).rows().get(0);
        assertThat(row.admitted()).isTrue();
    }

    @Test
    void aNonMemberHasNoLine() {
        DirectoryWorld w = world();
        w.account("ad.user", "dave", T); // in the tree, member of nothing
        w.member("ad.user", "alice", "admins", T, Applicability.CONTEMPORARY);
        assertThat(members(run(w, declared(Set.of("admins"), Set.of())))).doesNotContain("dave");
    }

    @Test
    void anUndeclaredGroupIsIgnored() {
        DirectoryWorld w = world();
        w.object("ad.group", "users", T, Applicability.CONTEMPORARY, Map.of("sam_account_name", "users", "group_scope", "global", "security_enabled", "true"));
        w.member("ad.user", "alice", "users", T, Applicability.CONTEMPORARY); // only in the undeclared group
        assertThat(run(w, declared(Set.of("admins"), Set.of())).rows()).isEmpty();
    }

    @Test
    void aDeclaredGroupNotObservedIsMissing() {
        DirectoryWorld w = world();
        w.member("ad.user", "alice", "admins", T, Applicability.CONTEMPORARY);
        Report r = run(w, declared(Set.of("admins", "operators"), Set.of())); // operators has no object
        assertThat(r.missing()).anyMatch(m -> m.criterion().equals("ad-member")
                && m.reason().code().equals("privileged-group-not-current") && m.about().nativeId().equals("operators"));
    }

    @Test
    void aMembershipLeftUncertainGoesToMissingNotALine() {
        DirectoryWorld w = world();
        w.account("ad.user", "eve", T);
        w.member("ad.user", "eve", "admins", T, Applicability.UNKNOWN); // its current state is not known
        Report r = run(w, declared(Set.of("admins"), Set.of()));
        assertThat(members(r)).doesNotContain("eve");
        assertThat(r.missing()).anyMatch(m -> m.criterion().equals("ad-member") && m.about().nativeId().equals(DirectoryWorld.guid("eve")));
    }
}
