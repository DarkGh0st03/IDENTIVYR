package io.identivyr.architecture;

import static com.tngtech.archunit.base.DescribedPredicate.not;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAPackage;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAnyPackage;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.lang.ArchRule;
import io.identivyr.architecture.ModuleGraph.Module;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** ArchUnit rules derived from {@link ModuleGraph}. */
final class BoundaryRules {

    private BoundaryRules() {
    }

    /** Classes of a module may reference IDENTIVYR classes only from itself and its allowed modules. */
    static ArchRule onlyAllowedModuleDependencies(Module module) {
        String[] permitted = Stream.concat(Stream.of(module.name()), module.allowed().stream())
                .map(name -> ModuleGraph.module(name).packagePattern())
                .toArray(String[]::new);
        return classes().that().resideInAPackage(module.packagePattern())
                .should().onlyDependOnClassesThat(
                        not(resideInAPackage(ModuleGraph.ROOT + "..")).or(resideInAnyPackage(permitted)))
                .as(String.format("%s may only depend on IDENTIVYR modules %s", module.name(), module.allowed()));
    }

    /** Domain modules are framework-free contracts: JDK and allowed IDENTIVYR modules only. */
    static ArchRule domainIsFrameworkFree(Module module) {
        List<String> permitted = new ArrayList<>(List.of("java..", module.packagePattern()));
        module.allowed().forEach(name -> permitted.add(ModuleGraph.module(name).packagePattern()));
        return classes().that().resideInAPackage(module.packagePattern())
                .should().onlyDependOnClassesThat().resideInAnyPackage(permitted.toArray(String[]::new))
                .as(String.format("domain module %s must depend only on the JDK and %s", module.name(), module.allowed()));
    }

    /** No class outside a runtime may reference that runtime: each runtime is its own trust boundary. */
    static ArchRule runtimeIsNotReferencedFromOutside(Module runtime) {
        return noClasses().that().resideOutsideOfPackage(runtime.packagePattern())
                .should().dependOnClassesThat().resideInAPackage(runtime.packagePattern())
                .as(String.format("nothing outside %s may depend on it", runtime.name()));
    }

    /** The one read-plane package that may use JDBC: the PostgreSQL connector (ADR-040 §2). */
    static final String READ_PLANE_JDBC_PACKAGE = "io.identivyr.app.readplane.connector.postgresql..";

    /**
     * The read plane holds the PostgreSQL JDBC driver for target discovery only (ADR-035 narrowed by
     * ADR-040 §2): no read-plane class outside the PostgreSQL connector may use JDBC or the driver.
     */
    static ArchRule readPlaneJdbcConfinedToPostgresqlConnector() {
        return noClasses().that().resideInAPackage("io.identivyr.app.readplane..")
                .and().resideOutsideOfPackage(READ_PLANE_JDBC_PACKAGE)
                .should().dependOnClassesThat().resideInAnyPackage("java.sql..", "org.postgresql..")
                .as("only the read plane's PostgreSQL connector may use JDBC or the PostgreSQL driver (ADR-040)");
    }

    /** No read-plane class uses a {@code javax.sql} data source: no pooling, no managed connections. */
    static ArchRule readPlaneHasNoDataSource() {
        return noClasses().that().resideInAPackage("io.identivyr.app.readplane..")
                .should().dependOnClassesThat().resideInAPackage("javax.sql..")
                .as("the read plane uses no javax.sql data source (ADR-035, ADR-040)");
    }

    /** The core's own evaluators: the current state, who is who, who can do what, and governance (M2, M3). */
    static final String[] CORE_EVALUATORS = {"io.identivyr.app.core.projection..", "io.identivyr.app.core.identity..",
        "io.identivyr.app.core.access..", "io.identivyr.app.core.governance.."};

    /**
     * What the verifier's identity learns from a cluster stays with the remediation it was asked for (ADR-054, second and
     * third condition of the amendment of M2-R-33): no evaluator may know of remediations, so none can use those answers.
     * That the read plane and the evaluators have no such identity follows from the module graph.
     */
    static ArchRule evaluatorsKnowNoRemediation() {
        return noClasses().that().resideInAnyPackage(CORE_EVALUATORS)
                .should().dependOnClassesThat().resideInAnyPackage("io.identivyr.app.core.remediation..", "io.identivyr.remediation..",
                        "io.identivyr.approval..")
                .as("no evaluator of the core uses a remediation or the answers of its verification (ADR-054)");
    }

    /** The one executor package that may use JDBC and Flyway: its own ledger (ADR-053). */
    static ArchRule executorJdbcConfinedToItsLedger() {
        return noClasses().that().resideInAPackage("io.identivyr.app.executor..")
                .and().resideOutsideOfPackage("io.identivyr.app.executor.ledger..")
                .should().dependOnClassesThat().resideInAnyPackage("java.sql..", "javax.sql..", "org.postgresql..", "org.flywaydb.core.api.configuration..", "org.flywaydb.core")
                .as("only the executor's ledger may use JDBC or Flyway (ADR-053)");
    }

    /**
     * Whoever opens a connection to a database of the platform goes through DatabaseChannel, which asks for verified TLS
     * and SCRAM (ADR-035). The pools of the applications are checked when they start; targets have rules of their own.
     */
    static ArchRule platformDatabasesAreReachedThroughTheChannel() {
        return classes().that().resideInAPackage("io.identivyr.app..").and().resideOutsideOfPackage(READ_PLANE_JDBC_PACKAGE)
                .and(DescribedPredicate.describe("open connections", c -> c.getDirectDependenciesFromSelf().stream()
                        .anyMatch(d -> OPENS_CONNECTIONS.matcher(d.getTargetClass().getName()).matches())))
                .should().dependOnClassesThat().haveFullyQualifiedName("io.identivyr.platform.security.DatabaseChannel")
                .as("only DatabaseChannel's addresses may be used to open a connection to a database of the platform (ADR-035)");
    }

    private static final Pattern OPENS_CONNECTIONS = Pattern.compile("java\\.sql\\.Driver(Manager)?|org\\.postgresql\\..*"
            + "|org\\.springframework\\.jdbc\\.datasource\\.[^.]*DataSource|org\\.springframework\\.boot\\.jdbc\\.DataSourceBuilder"
            + "|com\\.zaxxer\\.hikari\\.Hikari(Config|DataSource)|org\\.flywaydb\\.core\\.api\\.configuration\\.FluentConfiguration");
}
