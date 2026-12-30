package io.identivyr.app.core.audit;

import io.identivyr.evidence.Target;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Names in the ledger the object that somebody looked at, without telling which one it is (ADR-065): {@code v1.}, the name of
 * a key, and the HMAC-SHA-256 of the object with that key. Whoever has the key can look for an account they know. When the key
 * is destroyed, the rows stay, and nothing links them to an account any longer.
 *
 * <p>The keys are the lines of a file of their own. The first one writes, the others only search. The file is in no directory
 * that Spring reads, because Spring puts every file it reads in the environment of the program. No message contains a line of
 * the file.
 */
public final class ViewedObjects {

    /** An object of a source: an account, a group, a role. */
    public static final String OBJECT = "observed_object";
    /** An identity, by the identifier that the product gives it. */
    public static final String IDENTITY = "observed_identity";
    static final int MAX_KEYS = 8;
    /** Of the digits of a random key, this many differ; a key typed by hand can have fewer. */
    private static final int MIN_DIFFERENT_DIGITS = 8;
    private static final Pattern KEY = Pattern.compile("[0-9a-f]{64}");
    private static final int MAX_FILE = MAX_KEYS * 65;
    private static final String VERSION = "v1.";
    private static final int NAME_BYTES = 8;

    /** One key, and the name that its rows have. */
    private record Key(byte[] value, String prefix) {
    }

    private final List<Key> keys;

    private ViewedObjects(List<Key> keys) {
        this.keys = List.copyOf(keys);
    }

    /** Reads the keys, or refuses: the core must not start without them. */
    public static ViewedObjects read(Path file) {
        byte[] content;
        try (InputStream in = Files.newInputStream(file)) {
            content = in.readNBytes(MAX_FILE + 1);
        } catch (IOException e) {
            throw refused(file, "is missing or cannot be read");
        }
        if (content.length == 0) {
            throw refused(file, "is empty");
        }
        if (content.length > MAX_FILE) {
            throw refused(file, "has more than " + MAX_KEYS + " keys or other text");
        }
        String text = new String(content, StandardCharsets.ISO_8859_1);
        String[] lines = (text.endsWith("\n") ? text.substring(0, text.length() - 1) : text).split("\n", -1);
        List<Key> keys = new ArrayList<>();
        for (int i = 0; i < lines.length; i++) {
            if (!KEY.matcher(lines[i]).matches() || lines[i].chars().distinct().count() < MIN_DIFFERENT_DIGITS) {
                throw refused(file, "has something else than a key made by the command in line " + (i + 1));
            }
            byte[] value = HexFormat.of().parseHex(lines[i]);
            String prefix = VERSION + HexFormat.of().formatHex(mac(value, "name"), 0, NAME_BYTES) + ".";
            if (keys.stream().anyMatch(k -> k.prefix().equals(prefix))) {
                throw refused(file, "has the same key twice, the second time in line " + (i + 1));
            }
            keys.add(new Key(value, prefix));
        }
        return new ViewedObjects(keys);
    }

    private static Refused refused(Path file, String why) {
        return new Refused("the file of the keys that name viewed objects in the ledger " + why + ": " + file);
    }

    static final class Refused extends IllegalStateException {
        private Refused(String message) {
            super(message);
        }
    }

    /** Says it as the reason why the core did not start: otherwise it is the last cause of an error about a class. */
    static final class Failure extends AbstractFailureAnalyzer<Refused> {
        @Override
        protected FailureAnalysis analyze(Throwable root, Refused cause) {
            return new FailureAnalysis(cause.getMessage(), "If this installation already had a key, put its file back: with another key nobody"
                    + " can look for an account in the rows of before. Otherwise \"infra/admin-plane/admin-plane.sh bootstrap\" creates it."
                    + " IDENTIVYR_VIEWED_OBJECT_KEYS_FILE says where it is.", cause);
        }
    }

    /** What to write for an object of a source, observed or not: as it was asked for. */
    public Target object(String source, String type, String nativeId) {
        return target(keys.getFirst(), OBJECT, source, type, nativeId);
    }

    /** What to write for an identity, known or not. */
    public Target identity(String id) {
        return target(keys.getFirst(), IDENTITY, id);
    }

    /** Every name that the object can have in the ledger, one for each key. */
    public List<Target> namesOfObject(String source, String type, String nativeId) {
        return keys.stream().map(k -> target(k, OBJECT, source, type, nativeId)).toList();
    }

    /** Every name that the identity can have in the ledger, with the one in clear of the rows written before ADR-065. */
    public List<Target> namesOfIdentity(String id) {
        return Stream.concat(keys.stream().map(k -> target(k, IDENTITY, id)), Stream.of(new Target("identity", id))).toList();
    }

    /** How the names written with the keys of this program begin. */
    public List<String> prefixes() {
        return keys.stream().map(Key::prefix).toList();
    }

    private static Target target(Key key, String what, String... parts) {
        return new Target(what, key.prefix() + HexFormat.of().formatHex(mac(key.value(), what, parts)));
    }

    /** Every part with its length before it: no text can move from one part to the next and give the same bytes. */
    private static byte[] mac(byte[] key, String what, String... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update(("idv-viewed/1/" + what + "\n").getBytes(StandardCharsets.US_ASCII));
            for (String part : parts) {
                // A text that is not valid Unicode is refused: replaced, two different ones would have the same name.
                ByteBuffer bytes = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(part));
                mac.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.remaining()).flip());
                mac.update(bytes);
            }
            return mac.doFinal();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("the identifier is not valid Unicode");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA-256 is required by every Java platform", e);
        }
    }
}
