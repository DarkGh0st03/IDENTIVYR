package io.identivyr.app.core.governance;

import io.identivyr.governance.Declarations;
import io.identivyr.governance.InvalidDeclarationsException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads the declarations document (ADR-051 §2) from a file, or refuses it whole. The checks that a generic tree can no
 * longer make are here: size, UTF-8, one document only, and no key written twice. An error never repeats the content.
 */
public final class DeclarationsFile {

    static final int MAX_BYTES = 8 * 1024 * 1024;

    private static final JsonMapper JSON = JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();

    private DeclarationsFile() {
    }

    /**
     * @throws InvalidDeclarationsException if the content is not a valid document
     * @throws IOException if the file cannot be read
     */
    public static Declarations read(Path file) throws IOException {
        byte[] bytes;
        try (InputStream in = Files.newInputStream(file)) {
            bytes = in.readNBytes(MAX_BYTES + 1);
        }
        return decode(bytes);
    }

    static Declarations decode(byte[] bytes) {
        if (bytes.length > MAX_BYTES) {
            throw new InvalidDeclarationsException("too-large", "$");
        }
        Object tree;
        try {
            String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            tree = JSON.readValue(text, Object.class);
        } catch (CharacterCodingException e) {
            throw new InvalidDeclarationsException("not-utf-8", "$");
        } catch (JacksonException e) {
            throw new InvalidDeclarationsException("not-json-or-repeated-key", "$");
        }
        return Declarations.decode(tree);
    }
}
