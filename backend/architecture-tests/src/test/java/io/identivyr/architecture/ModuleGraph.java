package io.identivyr.architecture;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The allowed IDENTIVYR module graph (ADR-032), expressed as Java packages.
 *
 * <p>Must stay consistent with the {@code enforce-module-boundaries} whitelists in the module POMs:
 * Maven Enforcer checks declared dependencies, this graph checks actual class references.
 */
final class ModuleGraph {

    static final String ROOT = "io.identivyr";

    /** Module kinds. Domain modules must stay framework-free. */
    enum Kind { DOMAIN, PLATFORM, RUNTIME }

    record Module(String name, String basePackage, Kind kind, Set<String> allowed) {

        String packagePattern() {
            return basePackage + "..";
        }
    }

    static final Map<String, Module> MODULES = new LinkedHashMap<>();

    static {
        domain("model", "io.identivyr.model");
        domain("observation", "io.identivyr.observation", "model");
        // ADR-043 §9 (proposed amendment of ADR-032): correlation over the projection contract, read-only.
        domain("identity", "io.identivyr.identity", "model", "observation");
        domain("connector-spi", "io.identivyr.connector.spi", "model", "observation");
        // ADR-046 (amendment of ADR-032): access reads the projection contract. Governance receives observation
        // through access, so its POM allows it, but its own code must not use it: no edge here, on purpose.
        domain("access", "io.identivyr.access", "model", "observation");
        domain("governance", "io.identivyr.governance", "model", "access");
        domain("approval", "io.identivyr.approval", "model");
        domain("remediation", "io.identivyr.remediation", "model", "approval");
        domain("evidence", "io.identivyr.evidence", "model");
        domain("authz", "io.identivyr.authz", "model");

        add("security-baseline", "io.identivyr.platform.security", Kind.PLATFORM);

        add("core-app", "io.identivyr.app.core", Kind.RUNTIME,
                "model", "observation", "identity", "access", "governance", "approval", "remediation", "evidence",
                "authz", "security-baseline");
        add("read-plane-app", "io.identivyr.app.readplane", Kind.RUNTIME,
                "model", "observation", "connector-spi", "evidence", "security-baseline");
        add("executor-app", "io.identivyr.app.executor", Kind.RUNTIME,
                "model", "observation", "connector-spi", "approval", "remediation", "evidence", "security-baseline");
        add("approval-authority-app", "io.identivyr.app.approvalauthority", Kind.RUNTIME,
                "model", "approval", "evidence", "security-baseline");
        // ADR-054: it knows the questions and nothing of findings, observations or evidence.
        add("access-verifier-app", "io.identivyr.app.accessverifier", Kind.RUNTIME,
                "model", "approval", "remediation", "security-baseline");
    }

    private ModuleGraph() {
    }

    private static void domain(String name, String pkg, String... allowed) {
        add(name, pkg, Kind.DOMAIN, allowed);
    }

    private static void add(String name, String pkg, Kind kind, String... allowed) {
        for (String a : allowed) {
            if (!MODULES.containsKey(a)) {
                throw new IllegalStateException(name + " allows unknown or later-declared module " + a);
            }
        }
        MODULES.put(name, new Module(name, pkg, kind, Set.of(allowed)));
    }

    static Module module(String name) {
        Module module = MODULES.get(name);
        if (module == null) {
            throw new IllegalArgumentException("Unknown module " + name);
        }
        return module;
    }

    static List<Module> modules() {
        return List.copyOf(MODULES.values());
    }

    static List<Module> runtimes() {
        return MODULES.values().stream().filter(m -> m.kind() == Kind.RUNTIME).toList();
    }
}
