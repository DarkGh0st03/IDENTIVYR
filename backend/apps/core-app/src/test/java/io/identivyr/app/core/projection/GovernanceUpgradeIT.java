package io.identivyr.app.core.projection;

import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.catalog;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.history;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.k8s;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.lab;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.projection;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.rows;
import static io.identivyr.app.core.projection.PublicationCostUpgradeIT.version;
import static org.assertj.core.api.Assertions.assertThat;

import io.identivyr.app.core.governance.GovernanceEvaluator;
import io.identivyr.app.core.governance.GovernanceHistory;
import io.identivyr.app.core.governance.GovernanceHistory.Recorded;
import io.identivyr.app.core.persistence.PlatformTestDatabase;
import io.identivyr.governance.Declarations;
import io.identivyr.identity.IdentityConfiguration;
import io.identivyr.identity.IdentityConfiguration.EvaluationBounds;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The upgrade from V7 through V8 to V9 (M3-B) of a database with a history and a run that is received and not published. */
class GovernanceUpgradeIT {

    @Test
    @DisplayName("V9 adds the governance history and changes nothing else; a run in COMPLETING is published after it")
    void anUpgradeAddsTheHistoryAndChangesNothingElse() throws Exception {
        try (PlatformTestDatabase db = PlatformTestDatabase.atVersion("7"); PlatformTestDatabase current = PlatformTestDatabase.dedicated()) {
            ProjectionLab lab = lab(db);
            ProjectionLab writer = lab(current);
            ProjectionLab.Run open = history(writer);
            lab.now = writer.now;
            db.copyObservationsFrom(current);
            db.migrateTo("8");
            assertThat(open.receive(lab.store).status()).isEqualTo("COMPLETING");
            Map<String, String> rows = rows(db);
            Map<String, Object> projection = projection(lab);
            Map<String, String> catalog = catalog(db);

            var result = db.migrateTo("9");

            assertThat(result.migrationsExecuted).isEqualTo(1);
            assertThat(version(db)).isEqualTo("9");
            Map<String, String> after = new TreeMap<>(rows(db));
            assertThat(after.remove("governance_evaluation")).isEmpty();
            assertThat(after.remove("governance_finding_event")).isEmpty();
            assertThat(after).isEqualTo(rows);
            assertThat(projection(lab)).isEqualTo(projection);
            Map<String, String> added = new TreeMap<>(catalog(db));
            assertThat(added).containsAllEntriesOf(catalog);
            added.keySet().removeAll(catalog.keySet());
            assertThat(added.keySet()).isNotEmpty().allMatch(k -> k.contains("governance_"));
            added.forEach((what, is) -> {
                if (what.startsWith("function")) {
                    assertThat(is).as(what).startsWith("identivyr_owner definer=false {\"search_path=pg_catalog, pg_temp\"}"
                            + " {identivyr_owner=X/identivyr_owner} ");
                } else if (what.startsWith("constraint")) {
                    assertThat(is).as(what).startsWith("valid=true");
                } else if (what.startsWith("relation")) {
                    assertThat(is).as(what).startsWith("identivyr_owner ");
                }
            });

            // The first evaluation sees the published history and names the run that waits.
            Recorded first = evaluate(lab);
            assertThat(first.sequence()).isEqualTo(1);
            assertThat(first.notPublished()).containsExactly("k8s");
            assertThat(open.complete(lab.store).status()).isEqualTo("PUBLISHED");
            lab.advance(java.time.Duration.ofMinutes(1));
            assertThat(k8s(lab, 0, 14, "6").publish()).isEqualTo("PUBLISHED");
            Recorded second = evaluate(lab);
            assertThat(second.sequence()).isEqualTo(2);
            assertThat(second.notPublished()).isEmpty();
            assertThat(second.changes()).as("the discovery that arrived is evaluated").containsKey("CHANGED");
        }
    }

    static Recorded evaluate(ProjectionLab lab) throws Exception {
        Declarations declared = Declarations.decode(new TreeMap<>(Map.of("schema", Declarations.SCHEMA, "id", "upgrade", "version", 1, "people", "hr",
                "directories", List.of("ad"), "clusters", List.of("k8s"), "nonHumanOwners", List.of(), "roleBindings", List.of(),
                "privilegedGroups", List.of(), "exceptions", List.of())));
        IdentityConfiguration identity = new IdentityConfiguration(Optional.of("hr"), true, List.of(), EvaluationBounds.laboratory());
        return new GovernanceHistory(lab.dataSource).record(() ->
                new GovernanceEvaluator(lab.projection(), identity, GovernanceEvaluatorIT.BOUNDS).evaluate(declared));
    }
}
