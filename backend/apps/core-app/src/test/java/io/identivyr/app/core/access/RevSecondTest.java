package io.identivyr.app.core.access;
import static org.assertj.core.api.Assertions.assertThat;
import io.identivyr.observation.projection.Projection.*;
import io.identivyr.observation.projection.ProjectionEvidence.*;
import java.util.*;
import org.junit.jupiter.api.Test;
class RevSecondTest extends RevCommandTest {
    @Test void jsonNamesThePodRoutesAndTheGroups() {
        source("k8s", "kubernetes", EntryResult.COMPLETE_ELIGIBLE, K8S);
        String json = tools.jackson.databind.json.JsonMapper.builder().build().writeValueAsString(run(Optional.empty()));
        System.out.println("REV2 json " + json);
        assertThat(json).contains("daemonsets").contains("system:authenticated");
    }
    @Test void aPathWithNames() throws Exception {
        source("pg", "postgresql", EntryResult.COMPLETE_ELIGIBLE, List.of(new EntryKey("cluster", Kind.OBJECT, "pg.role")));
        object("pg", "pg.role", "20001", "cluster", "name", "app", "superuser", "true", "can_login", "false");
        String t = text(run(Optional.empty()));
        System.out.println("REV2 text " + t);
        assertThat(t.lines().filter(l -> l.startsWith("postgresql ")).findFirst().orElseThrow()).contains("20001");
    }
}
