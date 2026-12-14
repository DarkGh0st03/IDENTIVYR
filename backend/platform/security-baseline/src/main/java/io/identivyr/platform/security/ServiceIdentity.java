package io.identivyr.platform.security;

import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Service identities of IDENTIVYR runtimes for mutual TLS (M1.1): a SPIFFE-style URI, for example
 * {@code spiffe://identivyr.lab/read-plane/default}, carried as the only URI subject alternative name
 * of the runtime's certificate (the reconciliation's per-instance mTLS identity; SPIRE may issue
 * the same form later).
 *
 * <p>This class only reads names from certificates that the JDK's PKIX validation has already
 * accepted; it performs no cryptography itself.
 */
public final class ServiceIdentity {

    /** {@code spiffe://<trust domain>/<path>}: lowercase trust domain, path of lowercase segments. */
    public static final Pattern FORMAT =
            Pattern.compile("spiffe://[a-z0-9]([a-z0-9.-]{0,62}[a-z0-9])?(/[a-z0-9][a-z0-9._-]{0,62}){1,4}");

    private static final int URI_NAME = 6;

    private ServiceIdentity() {
    }

    public static String require(String identity) {
        if (identity == null || !FORMAT.matcher(identity).matches()) {
            throw new IllegalArgumentException("service identity must match " + FORMAT.pattern());
        }
        return identity;
    }

    /**
     * The certificate's service identity: its single URI subject alternative name, if that is a
     * well-formed service identity. Empty if there is none, more than one, or it is malformed, so a
     * certificate can never claim two identities.
     */
    public static Optional<String> of(X509Certificate certificate) {
        Collection<List<?>> names;
        try {
            names = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            return Optional.empty();
        }
        if (names == null) {
            return Optional.empty();
        }
        List<String> uris = new ArrayList<>();
        for (List<?> name : names) {
            if (name.size() == 2 && name.get(0) instanceof Integer type && type == URI_NAME
                    && name.get(1) instanceof String uri) {
                uris.add(uri);
            }
        }
        if (uris.size() != 1 || !FORMAT.matcher(uris.getFirst()).matches()) {
            return Optional.empty();
        }
        return Optional.of(uris.getFirst());
    }
}
