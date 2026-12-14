package io.identivyr.architecture;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import io.identivyr.access.fixture.AccessUsingSpring;
import io.identivyr.app.core.fixture.CoreCallingApprovalAuthority;
import io.identivyr.app.core.fixture.CoreUsingConnectorSpi;
import io.identivyr.app.readplane.fixture.ReadPlaneUsingJdbc;
import io.identivyr.app.approvalauthority.ApprovalAuthorityApplication;
import io.identivyr.connector.spi.ConnectorSpiModule;
import io.identivyr.model.ModelModule;
import io.identivyr.model.fixture.ModelReferencingExecutor;
import io.identivyr.app.executor.ExecutorApplication;
import org.junit.jupiter.api.Test;

/**
 * Proves that the boundary rules detect violations. Each fixture (test sources only, never part of
 * a production artifact) deliberately breaks one rule.
 */
class BoundaryRulesSelfTest {

    private static JavaClasses importOf(Class<?>... types) {
        return new ClassFileImporter().importClasses(types);
    }

    @Test
    void domainModuleReferencingARuntimeIsRejected() {
        var classes = importOf(ModelReferencingExecutor.class, ExecutorApplication.class);

        assertThatThrownBy(() -> BoundaryRules.onlyAllowedModuleDependencies(ModuleGraph.module("model"))
                .check(classes)).isInstanceOf(AssertionError.class);
        assertThatThrownBy(() -> BoundaryRules.runtimeIsNotReferencedFromOutside(ModuleGraph.module("executor-app"))
                .check(classes)).isInstanceOf(AssertionError.class);
    }

    @Test
    void coreReferencingTheApprovalAuthorityIsRejected() {
        var classes = importOf(CoreCallingApprovalAuthority.class, ApprovalAuthorityApplication.class);

        assertThatThrownBy(() -> BoundaryRules.onlyAllowedModuleDependencies(ModuleGraph.module("core-app"))
                .check(classes)).isInstanceOf(AssertionError.class);
        assertThatThrownBy(() -> BoundaryRules.runtimeIsNotReferencedFromOutside(
                ModuleGraph.module("approval-authority-app")).check(classes)).isInstanceOf(AssertionError.class);
    }

    @Test
    void coreReferencingConnectorContractsIsRejected() {
        var classes = importOf(CoreUsingConnectorSpi.class, ConnectorSpiModule.class);

        assertThatThrownBy(() -> BoundaryRules.onlyAllowedModuleDependencies(ModuleGraph.module("core-app"))
                .check(classes)).isInstanceOf(AssertionError.class);
    }

    @Test
    void domainModuleUsingAFrameworkIsRejected() {
        var classes = importOf(AccessUsingSpring.class);

        assertThatThrownBy(() -> BoundaryRules.domainIsFrameworkFree(ModuleGraph.module("access"))
                .check(classes)).isInstanceOf(AssertionError.class);
    }

    @Test
    void readPlaneJdbcOutsideThePostgresqlConnectorIsRejected() {
        var classes = importOf(ReadPlaneUsingJdbc.class);

        assertThatThrownBy(() -> BoundaryRules.readPlaneJdbcConfinedToPostgresqlConnector().check(classes))
                .isInstanceOf(AssertionError.class);
        assertThatThrownBy(() -> BoundaryRules.readPlaneHasNoDataSource().check(classes))
                .isInstanceOf(AssertionError.class);
    }

    @Test
    void legalDependencyIsAccepted() {
        var classes = importOf(ConnectorSpiModule.class, ModelModule.class);

        assertThatCode(() -> BoundaryRules.onlyAllowedModuleDependencies(ModuleGraph.module("connector-spi"))
                .check(classes)).doesNotThrowAnyException();
    }
}
