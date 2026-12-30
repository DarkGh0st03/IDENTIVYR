package io.identivyr.governance;

import static io.identivyr.governance.DeclarationDecoder.each;
import static io.identivyr.governance.DeclarationDecoder.invalid;
import static io.identivyr.governance.DeclarationDecoder.once;
import static io.identivyr.governance.DeclarationDecoder.text;

import io.identivyr.governance.Declarations.CredentialPolicy;
import io.identivyr.governance.Declarations.CredentialPolicyKey;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * The optional {@code credentialPolicy} section (G10): for one source and account type, a maximum age, whether an expiry is
 * mandatory, and a warning window. Read strictly (correction 6 of the review): a repeated pair, an unknown source, a type
 * that is not of the source, a number out of range, or a field that can never apply to the type all refuse the document, so
 * a declared policy always means something is judged.
 */
final class CredentialPolicyDecoder {

    static final String SECTION = "credentialPolicy";

    private static final int MAX_DAYS = 36_500;

    private static final Set<String> KEYS = Set.of("source", "type", "maxAgeDays", "expiryRequired", "warnBeforeDays",
            "reason", "approvedBy");

    private CredentialPolicyDecoder() {
    }

    /** @param directories, clusters, databaseServers the declared sources, to check the source and its account types */
    static SortedMap<CredentialPolicyKey, CredentialPolicy> decode(Map<String, Object> root, Set<String> directories,
            Set<String> clusters, Set<String> databaseServers) {
        SortedMap<CredentialPolicyKey, CredentialPolicy> out = new TreeMap<>();
        each(root, SECTION, (item, at) -> {
            Map<String, Object> o = allowed(item, at);
            String source = text(o, "source", at);
            String type = text(o, "type", at);
            Set<String> types = typesOf(source, directories, clusters, databaseServers);
            if (types.isEmpty()) {
                throw invalid("unknown-source", at + ".source");
            }
            if (!types.contains(type)) {
                throw invalid("type-not-of-source", at + ".type");
            }
            text(o, "reason", at);
            text(o, "approvedBy", at);
            Optional<Integer> maxAge = days(o, "maxAgeDays", at);
            Optional<Integer> warn = days(o, "warnBeforeDays", at);
            boolean expiryRequired = bool(o, "expiryRequired", at);
            if (maxAge.isEmpty() && !expiryRequired && warn.isEmpty()) {
                // A policy that judges nothing would make the document seem to control something.
                throw invalid("empty-policy", at);
            }
            if (type.equals(Declarations.COMPUTER) && (maxAge.isPresent() || expiryRequired)) {
                // A computer rotates its own password: a maximum age or a mandatory expiry can never apply.
                throw invalid("field-not-for-type", at);
            }
            once(out.put(new CredentialPolicyKey(source, type), new CredentialPolicy(maxAge, expiryRequired, warn)), at);
        });
        return out;
    }

    private static Set<String> typesOf(String source, Set<String> directories, Set<String> clusters,
            Set<String> databaseServers) {
        if (directories.contains(source)) {
            return Set.of(Declarations.USER, Declarations.COMPUTER);
        }
        if (clusters.contains(source)) {
            return Set.of(Declarations.SERVICE_ACCOUNT);
        }
        if (databaseServers.contains(source)) {
            return Set.of(Declarations.DATABASE_ROLE);
        }
        return Set.of();
    }

    private static Map<String, Object> allowed(Object node, String at) {
        if (!(node instanceof Map<?, ?> map)) {
            throw invalid("not-an-object", at);
        }
        Map<String, Object> out = new TreeMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            if (!(e.getKey() instanceof String key) || !KEYS.contains(key)) {
                throw invalid("unknown-key", at);
            }
            out.put(key, e.getValue());
        }
        return out;
    }

    private static Optional<Integer> days(Map<String, Object> o, String key, String at) {
        if (!o.containsKey(key)) {
            return Optional.empty(); // the key is absent; a key present with null is rejected below
        }
        Object v = o.get(key);
        if (!(v instanceof Integer n) || n < 1 || n > MAX_DAYS) {
            throw invalid("invalid-number", at + "." + key);
        }
        return Optional.of(n);
    }

    private static boolean bool(Map<String, Object> o, String key, String at) {
        if (!o.containsKey(key)) {
            return false; // the key is absent; a key present with null is rejected below
        }
        Object v = o.get(key);
        if (!(v instanceof Boolean b)) {
            throw invalid("invalid-boolean", at + "." + key);
        }
        return b;
    }
}
