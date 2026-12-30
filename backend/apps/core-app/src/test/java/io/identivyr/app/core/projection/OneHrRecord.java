package io.identivyr.app.core.projection;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/** The source {@code hr}, read completely two minutes ago: one employee in service. For the tests of other packages. */
public final class OneHrRecord {

    private OneHrRecord() {
    }

    public static void publish(PlatformTestDatabase db) {
        ProjectionLab lab = new ProjectionLab(db).configure("hr", "hr-1", "hr-csv", null, ProjectionLab.grant("source", List.of("hr.employee"), List.of()));
        lab.now = Instant.now().minusSeconds(120);
        lab.run("hr").observed("source", "hr.employee", "E1", Map.of("employment_status", "active")).publish();
    }
}
