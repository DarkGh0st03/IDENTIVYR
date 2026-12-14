package io.identivyr.architecture;

import static com.tngtech.archunit.base.DescribedPredicate.not;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAPackage;
import static com.tngtech.archunit.core.domain.JavaClass.Predicates.resideInAnyPackage;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.lang.ArchRule;
import io.identivyr.architecture.ModuleGraph.Module;
import java.util.ArrayList;
import java.util.List;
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
}
