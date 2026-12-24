package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.catalog;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.history;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.lab;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.projection;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.rows;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.version;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.persistence.PlatformTestDatabase;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The upgrade from V9 to V10 (M4-C) of a database with a history, its findings and a run that is not published yet. */
class RemediationUpgradeIT {

    @Test
    @DisplayName("V10 adds the remediations and changes nothing else; a run in COMPLETING is published after it")
    void anUpgradeAddsTheRemediationsAndChangesNothingElse() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("7"); PlatformTestDatabase current = PlatformTestDatabase.dedicated()) {
            ProjectionLab lab = lab(db);
            ProjectionLab writer = lab(current);
            ProjectionLab.Run open = history(writer);
            lab.now = writer.now;
            db.copyObservationsFrom(current);
            db.migrateTo("9");
            assertThat(open.receive(lab.store).status()).isEqualTo("COMPLETING");
            assertThat(GovernanceUpgradeIT.evaluate(lab).sequence()).isEqualTo(1);
            Map<String, String> rows = rows(db);
            Map<String, Object> projection = projection(lab);
            Map<String, String> catalog = catalog(db);

            assertThat(db.migrateTo("10").migrationsExecuted).isEqualTo(1);

            assertThat(version(db)).isEqualTo("10");
            Map<String, String> after = new TreeMap<>(rows(db));
            for (String table : new String[] {"remediation", "remediation_event", "remediation_access_review"}) {
                assertThat(after.remove(table)).as(table).isEmpty();
            }
            assertThat(after).isEqualTo(rows);
            assertThat(projection(lab)).isEqualTo(projection);
            Map<String, String> added = new TreeMap<>(catalog(db));
            assertThat(added).containsAllEntriesOf(catalog);
            added.keySet().removeAll(catalog.keySet());
            assertThat(added.keySet()).isNotEmpty().allMatch(k -> k.contains("remediation"));
            added.forEach((what, is) -> {
                if (what.startsWith("function")) {
                    assertThat(is).as(what).startsWith("identivyr_owner").contains("{\"search_path=pg_catalog, pg_temp\"} {identivyr_owner=X/identivyr_owner} ");
                } else if (what.startsWith("constraint")) {
                    assertThat(is).as(what).startsWith("valid=true");
                } else if (what.startsWith("relation")) {
                    assertThat(is).as(what).startsWith("identivyr_owner ");
                }
            });
            assertThat(open.complete(lab.store).status()).isEqualTo("PUBLISHED");
            assertThat(GovernanceUpgradeIT.evaluate(lab).sequence()).isEqualTo(2);
        }
    }
}
