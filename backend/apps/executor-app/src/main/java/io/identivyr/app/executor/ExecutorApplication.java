package io.identivyr.app.executor;

import io.identivyr.platform.security.SecurityBaselineConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;

/**
 * Privileged execution plane: deletes one approved Kubernetes RoleBinding (M4-B, ADR-053).
 *
 * <p>Commands ({@link ExecutorCommands}): {@code execute}, {@code abandon <operation id>}, {@code migrate}. No
 * argument starts the runtime, which exposes health, liveness and readiness probes only and executes nothing.
 */
@SpringBootApplication
@Import(SecurityBaselineConfiguration.class)
public class ExecutorApplication {

    public static void main(String[] args) {
        if (args.length > 0) {
            System.exit(switch (args[0]) {
                case "execute" -> ExecutorCommands.execute(System.getenv(), System.out, System.err);
                case "abandon" -> ExecutorCommands.abandon(args.length == 2 ? args[1] : "", System.getenv(), System.out, System.err);
                case "migrate" -> ExecutorCommands.migrate(System.getenv(), System.out, System.err);
                default -> {
                    System.err.println("unknown command; use execute, abandon or migrate");
                    yield ExecutorCommands.CONFIGURATION_ERROR;
                }
            });
        }
        SpringApplication.run(ExecutorApplication.class, args);
    }
}
