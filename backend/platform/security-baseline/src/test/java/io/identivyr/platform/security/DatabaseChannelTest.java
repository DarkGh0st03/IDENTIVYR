package io.identivyr.platform.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DatabaseChannelTest {

    @TempDir
    Path directory;
    private Path certificate;

    @BeforeEach
    void certificate() throws IOException {
        certificate = Files.createFile(directory.resolve("a&sslmode=disable.pem"));
    }

    @Test
    @DisplayName("SCRAM and the server's certificate are required, whatever harmless settings the address has")
    void required() {
        assertThat(DatabaseChannel.url("jdbc:postgresql://127.0.0.1:1/a", certificate))
                .startsWith("jdbc:postgresql://127.0.0.1:1/a?requireAuth=scram-sha-256&sslmode=verify-full&sslrootcert=")
                .endsWith("a%26sslmode%3Ddisable.pem");
        assertThat(DatabaseChannel.url("jdbc:postgresql://127.0.0.1:1/a?ApplicationName=x&connectTimeout=5", certificate))
                .startsWith("jdbc:postgresql://127.0.0.1:1/a?ApplicationName=x&connectTimeout=5&requireAuth=scram-sha-256&sslmode=verify-full&");
    }

    @ParameterizedTest
    @ValueSource(strings = {"jdbc:postgresql://127.0.0.1/a?requireAuth=none", "jdbc:postgresql://127.0.0.1/a?REQUIREAUTH=md5",
        "jdbc:postgresql://127.0.0.1/a?connectTimeout=5&password=x", "jdbc:postgresql://127.0.0.1/a?sslmode=disable",
        "jdbc:postgresql://127.0.0.1/a?%72equireAuth=none", "jdbc:postgresql://127.0.0.1/a?", "jdbc:h2:mem:a", ""})
    @DisplayName("An address that sets anything else, or is not PostgreSQL's, is refused")
    void refused(String address) {
        assertThatIllegalArgumentException().isThrownBy(() -> DatabaseChannel.url(address, certificate));
    }

    @Test
    @DisplayName("Without the certificate there is no connection")
    void noCertificate() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> DatabaseChannel.url("jdbc:postgresql://127.0.0.1:1/a", directory.resolve("none.pem")));
    }

    @Test
    @DisplayName("Settings given apart from the address must be the required ones and no other")
    void settings() {
        String address = "jdbc:postgresql://127.0.0.1:1/a?loginTimeout=3";
        DatabaseChannel.check(address, settings("scram-sha-256", "verify-full", certificate.toString()));
        for (Properties p : List.of(new Properties(), settings("scram-sha-256,password", "verify-full", certificate.toString()),
                settings("scram-sha-256", "verify-ca", certificate.toString()), settings("scram-sha-256", "verify-full", " "),
                settings("scram-sha-256", "verify-full", directory.resolve("none.pem").toString()))) {
            assertThatIllegalArgumentException().isThrownBy(() -> DatabaseChannel.check(address, p));
        }
        Properties more = settings("scram-sha-256", "verify-full", certificate.toString());
        more.setProperty("sslfactory", "org.postgresql.ssl.NonValidatingFactory");
        assertThatIllegalArgumentException().isThrownBy(() -> DatabaseChannel.check(address, more));
        assertThatIllegalArgumentException().isThrownBy(() -> DatabaseChannel.check(address + "&sslmode=disable",
                settings("scram-sha-256", "verify-full", certificate.toString())));
    }

    private static Properties settings(String authentication, String mode, String certificate) {
        Properties p = new Properties();
        p.setProperty("requireAuth", authentication);
        p.setProperty("sslmode", mode);
        p.setProperty("sslrootcert", certificate);
        return p;
    }
}
