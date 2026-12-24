package io.identivyr.approval;

import java.util.UUID;
import java.util.regex.Pattern;

/** Validation of the fields of operations and grants. A value that does not match is refused, never repaired. */
final class Rules {

    static final Pattern SERVICE_IDENTITY =
            Pattern.compile("spiffe://[a-z0-9]([a-z0-9.-]{0,62}[a-z0-9])?(/[a-z0-9][a-z0-9._-]{0,62}){1,4}");
    static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    /** Kubernetes object UIDs, and the UID of {@code kube-system} that identifies a cluster. */
    static final Pattern KUBERNETES_UID = Pattern.compile("[0-9A-Za-z][0-9A-Za-z-]{0,63}");
    static final Pattern DNS_LABEL = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");
    static final Pattern DNS_SUBDOMAIN = Pattern.compile(
            "(?=.{1,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*");
    /**
     * Names of RBAC objects. Kubernetes accepts any path segment (so not {@code .} or {@code ..}); only printable ASCII is accepted here, so
     * that two names that look alike to an approver cannot be different names.
     */
    static final Pattern RBAC_NAME = Pattern.compile("(?!\\.{1,2}$)[!-~&&[^/%]]{1,253}");
    static final Pattern PERSON = Pattern.compile("[0-9A-Za-z][0-9A-Za-z-]{0,63}");
    static final Pattern REFERENCE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:/#@-]{0,199}");
    static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");
    static final Pattern KEY_ID = Pattern.compile("[a-z0-9][a-z0-9._-]{0,63}");

    private Rules() {
    }

    static String match(String value, Pattern pattern, String name) {
        if (value == null || !pattern.matcher(value).matches()) {
            throw new IllegalArgumentException(name + " is not valid");
        }
        return value;
    }

    /** A UUID in its one canonical text form: {@link UUID#fromString} alone also accepts shortened ones. */
    static UUID uuid(String value, String name) {
        try {
            UUID id = UUID.fromString(value);
            if (id.toString().equals(value)) {
                return id;
            }
        } catch (IllegalArgumentException e) {
            // Reported below, without the value.
        }
        throw new IllegalArgumentException(name + " is not valid");
    }
}
