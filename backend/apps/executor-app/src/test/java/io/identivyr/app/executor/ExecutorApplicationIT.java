package io.identivyr.app.executor;

import io.identivyr.testsupport.RuntimeBaselineContract;
import org.springframework.boot.test.context.SpringBootTest;

/** Integration test: starts the full identivyr-executor runtime on a random port and checks the baseline. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ExecutorApplicationIT extends RuntimeBaselineContract {
}
