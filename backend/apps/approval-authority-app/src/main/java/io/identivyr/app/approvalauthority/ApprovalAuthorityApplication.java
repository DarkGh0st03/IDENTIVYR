package io.identivyr.app.approvalauthority;

import io.identivyr.platform.security.SecurityBaselineConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;

/**
 * Isolated Approval Authority (future grant issuance).
 *
 * <p>M0.1 skeleton: exposes health, liveness and readiness probes only. Every other request is
 * rejected by the security baseline.
 */
@SpringBootApplication
@Import(SecurityBaselineConfiguration.class)
public class ApprovalAuthorityApplication {

    public static void main(String[] args) {
        SpringApplication.run(ApprovalAuthorityApplication.class, args);
    }
}
