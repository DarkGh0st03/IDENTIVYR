package io.identivyr.app.readplane;

import io.identivyr.testsupport.TestServicePki;
import io.identivyr.testsupport.TestServicePki.Store;
import io.identivyr.testsupport.TestServicePki.Usage;
import io.identivyr.testsupport.TestServicePki.Validity;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Service certificates shared by the read-plane tests (issuing them takes seconds each). */
public final class ReadPlanePki {

    public static final String CORE = "spiffe://identivyr.lab/core";
    public static final String READ_PLANE = "spiffe://identivyr.lab/read-plane/default";

    private static ReadPlanePki shared;

    public final TestServicePki pki;
    /** The core's server certificate. */
    public final Store core;
    /** The read plane's client certificate. */
    public final Store readPlane;
    /** A server certificate from the service CA with another identity. */
    public final Store impostor;
    /** A server certificate with the core's identity from a CA the read plane does not trust. */
    public final Store untrustedCore;

    private ReadPlanePki() throws IOException {
        Path directory = Files.createTempDirectory("identivyr-read-plane-pki");
        directory.toFile().deleteOnExit();
        pki = TestServicePki.create(directory);
        core = pki.issue(CORE, Usage.SERVER);
        readPlane = pki.issue(READ_PLANE, Usage.CLIENT);
        impostor = pki.issue("spiffe://identivyr.lab/impostor", Usage.SERVER);
        untrustedCore = pki.issue(CORE, Usage.SERVER, Validity.VALID, false);
    }

    public static synchronized ReadPlanePki get() {
        if (shared == null) {
            try {
                shared = new ReadPlanePki();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        return shared;
    }

    public Store truststore() {
        return pki.truststore();
    }
}
