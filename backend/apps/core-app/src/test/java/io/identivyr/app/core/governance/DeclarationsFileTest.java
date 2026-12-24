package io.identivyr.app.core.governance;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.identivyr.governance.InvalidDeclarationsException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DeclarationsFileTest {

    static final String VALID = """
            {"schema":"identivyr.governance-declarations/v1","id":"test","version":1,"people":"hr","directories":["ad"],
             "clusters":["k8s"],"nonHumanOwners":[],"roleBindings":[],"privilegedGroups":[],"exceptions":[]}""";

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static void refused(String code, byte[] content) {
        InvalidDeclarationsException e = catchThrowableOfType(InvalidDeclarationsException.class,
                () -> DeclarationsFile.decode(content));
        assertThat(e).as(code).isNotNull();
        assertThat(e.code()).isEqualTo(code);
        assertThat(e.getMessage()).isEqualTo(code + " at " + e.path());
        assertThat(e.getCause()).as("a parser error could repeat the content").isNull();
    }

    @Test
    void aValidFileIsRead(@TempDir Path dir) throws IOException {
        Path file = Files.writeString(dir.resolve("declarations.json"), VALID);
        assertThat(DeclarationsFile.read(file).people()).isEqualTo("hr");
        assertThatThrownBy(() -> DeclarationsFile.read(dir.resolve("missing"))).isInstanceOf(NoSuchFileException.class);
    }

    @Test
    void aRepeatedKeyIsRefusedAtEveryDepth() {
        refused("not-json-or-repeated-key", utf8(VALID.replace("\"version\":1", "\"version\":1,\"version\":2")));
        refused("not-json-or-repeated-key", utf8(VALID.replace("\"version\":1", "\"version\":1,\"version\":1")));
        refused("not-json-or-repeated-key", utf8(VALID.replace("\"version\":1", "\"version\":1,\"v\\u0065rsion\":2")));
        refused("not-json-or-repeated-key", utf8(VALID.replace("\"privilegedGroups\":[]",
                "\"privilegedGroups\":[{\"source\":\"ad\",\"name\":\"a\",\"members\":[],\"members\":[]}]")));
    }

    @Test
    void onlyOneWholeJsonDocumentIsAccepted() {
        refused("not-json-or-repeated-key", utf8(""));
        refused("not-json-or-repeated-key", utf8("secret-value"));
        refused("not-json-or-repeated-key", utf8(VALID.substring(0, VALID.length() - 1)));
        refused("not-json-or-repeated-key", utf8(VALID + VALID));
        refused("not-json-or-repeated-key", utf8(VALID + " x"));
        assertThat(DeclarationsFile.decode(utf8(VALID + " \n"))).isNotNull();
    }

    @Test
    void textThatIsNotUtf8IsRefusedAndNotRepaired() {
        byte[] bytes = utf8(VALID.replace("\"test\"", "\"t?st\""));
        bytes[VALID.indexOf("\"test\"") + 2] = (byte) 0xE9;
        refused("not-utf-8", bytes);
        refused("not-utf-8", VALID.getBytes(StandardCharsets.UTF_16));
    }

    @Test
    void theSizeIsLimitedExactly(@TempDir Path dir) throws IOException {
        byte[] padded = Arrays.copyOf(utf8(VALID), DeclarationsFile.MAX_BYTES);
        Arrays.fill(padded, VALID.length(), padded.length, (byte) ' ');
        assertThat(DeclarationsFile.decode(padded)).isNotNull();
        byte[] over = Arrays.copyOf(padded, padded.length + 1);
        over[padded.length] = ' ';
        refused("too-large", over);
        Path file = Files.write(dir.resolve("over"), over);
        assertThatThrownBy(() -> DeclarationsFile.read(file)).isInstanceOf(InvalidDeclarationsException.class)
                .hasMessage("too-large at $");
    }

    @Test
    void whatTheRulesRefuseIsRefusedHereToo() {
        refused("unknown-schema", utf8(VALID.replace("/v1", "/v2")));
        refused("not-an-object", utf8("[]"));
        refused("not-an-object", utf8("null"));
    }
}
