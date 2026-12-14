package io.identivyr.app.readplane;

import io.identivyr.testsupport.RuntimeBaselineContract;
import org.springframework.boot.test.context.SpringBootTest;

/** Integration test: starts the full identivyr-read-plane runtime on a random port and checks the baseline. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ReadPlaneApplicationIT extends RuntimeBaselineContract {
}
