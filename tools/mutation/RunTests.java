import static org.junit.platform.engine.discovery.ClassNameFilter.excludeClassNamePatterns;
import static org.junit.platform.engine.discovery.ClassNameFilter.includeClassNamePatterns;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectPackage;

import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.engine.discovery.ClassNameFilter;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;

/**
 * Laboratory tooling of {@code mutate.py --direct}: every test class of a package in this process, the slow property
 * tests last, and an end at the first failure. Exit code 0 only if at least one test ran and none failed, 1 at a
 * failure, 2 if there was no test.
 */
final class RunTests implements TestExecutionListener {

    private int run;

    private RunTests() {
    }

    public static void main(String[] args) {
        RunTests tests = new RunTests();
        String slow = ".*PropertiesTest";
        tests.execute(args[0], excludeClassNamePatterns(slow));
        tests.execute(args[0], includeClassNamePatterns(slow));
        System.out.println(tests.run + " tests passed");
        System.exit(tests.run == 0 ? 2 : 0);
    }

    private void execute(String name, ClassNameFilter which) {
        LauncherFactory.create().execute(LauncherDiscoveryRequestBuilder.request().selectors(selectPackage(name))
                .filters(includeClassNamePatterns(".*Test"), which).build(), this);
    }

    @Override
    public void executionFinished(TestIdentifier test, TestExecutionResult result) {
        if (result.getStatus() != TestExecutionResult.Status.SUCCESSFUL) {
            System.out.println("FAILED " + test.getDisplayName() + ": " + result.getThrowable().map(Throwable::toString).orElse("aborted"));
            System.out.flush();
            Runtime.getRuntime().halt(1);
        }
        run += test.isTest() ? 1 : 0;
    }
}
