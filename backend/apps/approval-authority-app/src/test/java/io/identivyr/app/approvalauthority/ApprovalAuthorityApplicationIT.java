package io.identivyr.app.approvalauthority;

import io.identivyr.testsupport.RuntimeBaselineContract;
import org.springframework.boot.test.context.SpringBootTest;

/** Integration test: starts the full identivyr-approval-authority runtime on a random port and checks the baseline. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ApprovalAuthorityApplicationIT extends RuntimeBaselineContract {
}
