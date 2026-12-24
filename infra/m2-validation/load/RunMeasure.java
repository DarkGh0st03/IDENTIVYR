import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;

import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;

/**
 * Laboratory tooling of {@code experiments.py}: runs one measurement that is written as a test class. Exit code 0 only if at least one test
 * ran and every one succeeded: a measurement that was skipped, because its parameter did not reach it, is no measurement.
 */
final class RunMeasure implements TestExecutionListener {

    private int run;
    private int failed;

    private RunMeasure() {
    }

    public static void main(String[] args) {
        RunMeasure measure = new RunMeasure();
        LauncherFactory.create().execute(LauncherDiscoveryRequestBuilder.request().selectors(selectClass(args[0])).build(), measure);
        System.out.println(measure.run + " run, " + measure.failed + " failed or skipped");
        System.exit(measure.failed > 0 ? 1 : measure.run == 0 ? 2 : 0);
    }

    @Override
    public void executionSkipped(TestIdentifier test, String reason) {
        failed++;
        System.out.println("SKIPPED " + test.getDisplayName() + ": " + reason);
    }

    @Override
    public void executionFinished(TestIdentifier test, TestExecutionResult result) {
        if (result.getStatus() != TestExecutionResult.Status.SUCCESSFUL) {
            failed++;
            System.out.println("FAILED " + test.getDisplayName());
            result.getThrowable().ifPresent(t -> t.printStackTrace(System.out));
        }
        run += test.isTest() ? 1 : 0;
    }
}
