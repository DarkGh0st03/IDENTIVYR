package io.identivyr.app.approvalauthority.operation;

import io.identivyr.approval.GrantSigner;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Set;

/**
 * Loads the authority's signing key from its file (ADR-052 §6; OpenBao replaces the file in M7). The authority does not
 * start if the key is missing, is not Ed25519, or can be read by others. No message contains key material.
 */
public final class SigningKey {

    private static final String HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String FOOTER = "-----END PRIVATE KEY-----";
    private static final Set<PosixFilePermission> OWNER_ONLY =
            EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

    private SigningKey() {
    }

    public static GrantSigner load(String keyId, Path file) {
        String pem;
        try {
            // Where the file system has no POSIX permissions (Windows), the operator's own access rules apply.
            if (Files.getFileStore(file).supportsFileAttributeView(PosixFileAttributeView.class)
                    && !OWNER_ONLY.containsAll(Files.getPosixFilePermissions(file))) {
                throw new IllegalStateException("the signing key file " + file + " must be readable by its owner only (0600 or 0400)");
            }
            pem = Files.readString(file, StandardCharsets.US_ASCII).strip();
        } catch (IOException e) {
            throw new IllegalStateException("the signing key file " + file + " cannot be read", e);
        }
        if (pem.startsWith(HEADER) && pem.endsWith(FOOTER)) {
            try {
                byte[] der = Base64.getMimeDecoder().decode(pem.substring(HEADER.length(), pem.length() - FOOTER.length()));
                return new GrantSigner(keyId, KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(der)));
            } catch (GeneralSecurityException | IllegalArgumentException e) {
                // Reported below, without the cause: it could describe the content.
            }
        }
        throw new IllegalStateException("the signing key file " + file + " does not hold an Ed25519 private key (PKCS#8 PEM)"
                + ", or the key identifier is not valid");
    }
}
