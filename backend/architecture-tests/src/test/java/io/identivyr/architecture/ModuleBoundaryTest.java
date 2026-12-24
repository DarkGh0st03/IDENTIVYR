package io.identivyr.architecture;

import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static org.assertj.core.api.Assertions.assertThat;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import io.identivyr.architecture.ModuleGraph.Kind;
import io.identivyr.architecture.ModuleGraph.Module;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/** Verifies the production classes of every module against the allowed module graph. */
class ModuleBoundaryTest {

    private static JavaClasses production;

    @BeforeAll
    static void importProductionClasses() {
        production = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages(ModuleGraph.ROOT);
    }

    static Stream<Module> modules() {
        return ModuleGraph.modules().stream();
    }

    static Stream<Module> domainModules() {
        return modules().filter(m -> m.kind() == Kind.DOMAIN);
    }

    static Stream<Module> runtimes() {
        return ModuleGraph.runtimes().stream();
    }

    @Test
    void everyModuleIsPresentOnTheClasspath() {
        for (Module module : ModuleGraph.modules()) {
            assertThat(production.stream().anyMatch(c -> c.getPackageName().startsWith(module.basePackage())))
                    .as("classes of module %s", module.name())
                    .isTrue();
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("modules")
    void moduleOnlyDependsOnAllowedModules(Module module) {
        BoundaryRules.onlyAllowedModuleDependencies(module).check(production);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("domainModules")
    void domainModuleIsFrameworkFree(Module module) {
        BoundaryRules.domainIsFrameworkFree(module).check(production);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("runtimes")
    void runtimeIsNotReferencedFromOutside(Module runtime) {
        BoundaryRules.runtimeIsNotReferencedFromOutside(runtime).check(production);
    }

    @Test
    void coreHasNoConnectorAccess() {
        noClasses().that().resideInAPackage("io.identivyr.app.core..")
                .should().dependOnClassesThat().resideInAPackage("io.identivyr.connector..")
                .because("the core holds no target credentials and never talks to targets (ADR-032)")
                .check(production);
    }

    @Test
    void evaluatorsKnowNoRemediation() {
        assertThat(production.stream().map(c -> c.getPackageName())).contains("io.identivyr.app.core.projection", "io.identivyr.app.core.identity",
                "io.identivyr.app.core.access", "io.identivyr.app.core.governance");
        BoundaryRules.evaluatorsKnowNoRemediation().check(production);
    }

    @Test
    void readPlaneJdbcIsConfinedToThePostgresqlConnector() {
        BoundaryRules.readPlaneJdbcConfinedToPostgresqlConnector().check(production);
        BoundaryRules.readPlaneHasNoDataSource().check(production);
    }

    @Test
    void executorJdbcIsConfinedToItsLedger() {
        BoundaryRules.executorJdbcConfinedToItsLedger().check(production);
    }

    @Test
    void platformDatabasesAreReachedThroughTheChannel() {
        BoundaryRules.platformDatabasesAreReachedThroughTheChannel().check(production);
    }

    @Test
    void modulesAreFreeOfCycles() {
        slices().matching("io.identivyr.(**)").should().beFreeOfCycles().check(production);
    }
}
