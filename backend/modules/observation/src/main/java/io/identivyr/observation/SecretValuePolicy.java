package io.identivyr.observation;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Secret-value denial for observations (SG-1, threat-model X9): an observation never carries a
 * credential, key or token value, only metadata about it.
 *
 * <p>The primary control is each connector's allow-list of attributes: a connector emits only the
 * attributes it declares. This policy is defence in depth, applied by every {@link Facts} instance,
 * so both the read plane (before delivery) and the core (on ingestion) enforce it:
 *
 * <ul>
 *   <li>attribute names that denote secrets are refused, whatever their value;
 *   <li>values shaped like secret material are refused: PEM blocks and JSON Web Tokens.
 * </ul>
 *
 * <p>The value check is a heuristic and cannot recognise every secret (a password is just text);
 * that is why the name check and the connector allow-lists come first.
 */
public final class SecretValuePolicy {

    private static final List<String> SECRET_NAME_PARTS = List.of(
            "password", "passwd", "pwd", "secret", "token", "credential", "privatekey", "apikey", "accesskey",
            "keytab", "passphrase", "unicodepwd", "supplementalcredentials", "pwdhistory", "privkey", "sessionkey");

    private static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*");

    private SecretValuePolicy() {
    }

    /** True if an attribute of this name could hold a secret value. */
    public static boolean isSecretName(String attribute) {
        String normalized = attribute.toLowerCase(Locale.ROOT).replace("_", "").replace("-", "").replace(".", "");
        return SECRET_NAME_PARTS.stream().anyMatch(normalized::contains);
    }

    /** True if the value looks like secret material. */
    public static boolean looksLikeSecret(String value) {
        return value.contains("-----BEGIN ") || JWT.matcher(value).find();
    }

    static void check(String attribute, String value) {
        if (isSecretName(attribute)) {
            throw new InvalidObservationException("attribute " + attribute + " denotes a secret and is never observed");
        }
        if (looksLikeSecret(value)) {
            throw new InvalidObservationException("value of attribute " + attribute + " looks like secret material");
        }
    }
}
