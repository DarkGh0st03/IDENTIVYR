package io.identivyr.testsupport;

import io.identivyr.testsupport.FalsePostgres.Asks;
import java.io.IOException;
import java.nio.file.Path;

/** The servers that could answer in place of a stopped database, for the tests of every application that has one. */
public enum Impostor {
    WITHOUT_TLS,
    WITH_ANOTHER_CERTIFICATE,
    /** The certificate that the client trusts, but for another host. */
    WITH_ANOTHER_NAME,
    /** These have even the real key: SCRAM still keeps the password from them. */
    WITH_THE_REAL_KEY_ASKING_THE_PASSWORD,
    WITH_THE_REAL_KEY_ASKING_MD5,
    WITH_THE_REAL_KEY_ASKING_NOTHING;

    private static final TestDatabaseCertificate REAL = TestDatabaseCertificate.shared();
    private static final TestDatabaseCertificate OTHER = TestDatabaseCertificate.create("dns:localhost,ip:127.0.0.1");
    private static final TestDatabaseCertificate ELSEWHERE = TestDatabaseCertificate.create("dns:database.example,ip:127.0.0.9");

    public FalsePostgres start() throws IOException {
        return switch (this) {
            case WITHOUT_TLS -> new FalsePostgres(Asks.PASSWORD_IN_CLEAR, null);
            case WITH_ANOTHER_CERTIFICATE -> new FalsePostgres(Asks.PASSWORD_IN_CLEAR, OTHER);
            case WITH_ANOTHER_NAME -> new FalsePostgres(Asks.PASSWORD_IN_CLEAR, ELSEWHERE);
            case WITH_THE_REAL_KEY_ASKING_THE_PASSWORD -> new FalsePostgres(Asks.PASSWORD_IN_CLEAR, REAL);
            case WITH_THE_REAL_KEY_ASKING_MD5 -> new FalsePostgres(Asks.MD5, REAL);
            case WITH_THE_REAL_KEY_ASKING_NOTHING -> new FalsePostgres(Asks.NOTHING, REAL);
        };
    }

    /** The certificate that the client was given. */
    public Path trusted() {
        return (this == WITH_ANOTHER_NAME ? ELSEWHERE : REAL).file();
    }

    /** Whether the client should at least name its user to this server. */
    public boolean hasTheRealKey() {
        return name().startsWith("WITH_THE_REAL_KEY");
    }

    /** @throws AssertionError if the server learned something, or if no client came */
    public void learnedNothing(FalsePostgres server) {
        if (server.contacts() == 0) {
            throw new AssertionError("no client came");
        }
        if (server.connections() > 0 != hasTheRealKey()) {
            throw new AssertionError(this + ": " + server.connections() + " clients named their user");
        }
        if (!server.received().isEmpty()) {
            throw new AssertionError(this + " received " + server.received().length() + " bytes");
        }
    }
}
