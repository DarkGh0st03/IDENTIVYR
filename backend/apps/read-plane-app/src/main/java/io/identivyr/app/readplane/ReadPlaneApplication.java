package io.identivyr.app.readplane;

import io.identivyr.platform.security.SecurityBaselineConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;

/**
 * Read plane: observation with read-only target access.
 *
 * <p>Commands: no argument starts the runtime, which exposes health, liveness and readiness probes
 * only (every other request is rejected by the security baseline); {@code discover} runs one full
 * discovery, delivers it to the core over mutual TLS and exits ({@link DiscoverCommand}). The read
 * plane pushes to the core and accepts no inbound connection for discovery.
 */
@SpringBootApplication
@Import(SecurityBaselineConfiguration.class)
public class ReadPlaneApplication {

    public static void main(String[] args) {
        if (args.length > 0 && "discover".equals(args[0])) {
            System.exit(DiscoverCommand.run(System.getenv(), System.out, System.err));
        }
        SpringApplication.run(ReadPlaneApplication.class, args);
    }
}
