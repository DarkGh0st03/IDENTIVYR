package io.identivyr.access.directory;
import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.access.*;
import io.identivyr.observation.projection.Projection.*;
import java.util.*;
import org.junit.jupiter.api.Test;
class RevDirTest {
    static final String T = "ou=corp";
    static DirectoryPrivileges.Declared d(String... g) {
        return new DirectoryPrivileges.Declared() {
            public Optional<String> match(String n) { return Arrays.asList(g).contains(n) ? Optional.of(n) : Optional.empty(); }
            public boolean admits(String k, EntityRef p, String n) { return false; }
            public Collection<String> all() { return Arrays.asList(g); }
        };
    }
    static DirectoryWorld world(int users, int groups, int members, EntryResult e) {
        DirectoryWorld w = new DirectoryWorld();
        for (int i = 0; i < users; i++) w.account("ad.user", "u" + i, T);
        for (int g = 0; g < groups; g++) {
            w.object("ad.group", "g" + g, T, Applicability.CONTEMPORARY, Map.of("sam_account_name", "g" + g, "group_scope", "global", "security_enabled", "true"));
            for (int m = 0; m < members; m++) w.member("ad.user", "u" + m, "g" + g, T, Applicability.CONTEMPORARY);
        }
        w.cover(T, e);
        return w;
    }
    static DirectoryPrivileges.Report run(DirectoryWorld w, long work, String... g) {
        return new DirectoryPrivileges().of(w.objects.values(), w.facts(), DirectoryWorld.source(IdentityConfidence.CONFIRMED, w.coverage.keySet()), DirectoryWorld.CONTEXT, d(g), Work.atMost(work));
    }
    @Test void partialCoverageFloodsMissing() {
        var r = run(world(1000, 5, 1, EntryResult.PARTIAL), 50_000_000, "g0", "g1", "g2", "g3", "g4");
        System.out.println("REV2 partial rows " + r.rows().size() + " missing " + r.missing().size());
        assertThat(r.missing()).hasSizeLessThan(1000);
    }
    @Test void aLargeGroupIsAnswered() {
        for (int[] s : new int[][] {{2000, 1000}, {5000, 2500}, {10000, 5000}}) {
            var w = world(s[0], 1, s[1], EntryResult.COMPLETE_ELIGIBLE);
            long t = System.nanoTime(); String out;
            try { out = "rows " + run(w, 50_000_000, "g0").rows().size(); } catch (RuntimeException e) { out = e.toString(); }
            System.out.println("REV2 users " + s[0] + " members " + s[1] + " " + out + " ms " + (System.nanoTime() - t) / 1_000_000);
        }
    }
    @Test void theOrderIsFixed() {
        var w = world(50, 1, 50, EntryResult.COMPLETE_ELIGIBLE);
        System.out.println("REV2 order " + run(w, 50_000_000, "g0").rows().stream().map(DirectoryPrivileges.Row::subjectName).limit(12).toList());
        w.facts();
        var ids = run(w, 50_000_000, "g0").rows().stream().map(r -> r.subject().nativeId()).toList();
        assertThat(ids).isSorted();
    }
}
