package io.identivyr.app.core.console;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The files of a production build of the console, read once at start: a request can name one of them and nothing else.
 *
 * @param files  by request path, such as {@code /main-ABCDEFGH.js}
 * @param scripts the CSP sources of the scripts written inside the page
 */
record ConsoleFiles(Map<String, File> files, List<String> scripts) {

    static final String PAGE = "/index.html";
    private static final Pattern INLINE_SCRIPT = Pattern.compile("<script(?![^>]*\\ssrc\\s*=)[^>]*>(.*?)</script>", Pattern.DOTALL | Pattern.CASE_INSENSITIVE);
    /** The build puts a digest of the content in the name, so that the content of a name never changes. */
    private static final Pattern HASHED = Pattern.compile(".*-[A-Za-z0-9_-]{8}\\.(js|css|woff2)");
    private static final Map<String, String> TYPES = Map.of("html", "text/html;charset=UTF-8", "js", "text/javascript;charset=UTF-8",
            "css", "text/css;charset=UTF-8", "svg", "image/svg+xml", "png", "image/png", "ico", "image/x-icon", "woff2", "font/woff2");

    record File(byte[] content, String type, boolean unchanging) {
    }

    /** Refuses a directory that is not a production build: no page, a source map, or a file of an unexpected kind. */
    static ConsoleFiles read(Path directory) throws IOException {
        Map<String, File> files = new HashMap<>();
        List<Path> found;
        try (Stream<Path> all = Files.walk(directory)) {
            found = all.filter(p -> !Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)).toList();
        }
        for (Path file : found) {
            String name = "/" + directory.relativize(file).toString().replace('\\', '/');
            String type = TYPES.get(name.substring(name.lastIndexOf('.') + 1));
            if (type == null || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                throw new IllegalStateException("the console directory is not a production build: it contains " + name);
            }
            byte[] content = Files.readAllBytes(file);
            if (new String(content, StandardCharsets.ISO_8859_1).contains("sourceMappingURL=")) {
                throw new IllegalStateException("the console directory is not a production build: " + name + " names a source map");
            }
            files.put(name, new File(content, type, HASHED.matcher(name).matches()));
        }
        File page = files.get(PAGE);
        if (page == null) {
            throw new IllegalStateException("the console directory has no index.html");
        }
        List<String> scripts = INLINE_SCRIPT.matcher(new String(page.content(), StandardCharsets.UTF_8)).results()
                .map(script -> "'sha256-" + Base64.getEncoder().encodeToString(sha256(script.group(1))) + "'").distinct()
                .collect(Collectors.toList());
        return new ConsoleFiles(Map.copyOf(files), List.copyOf(scripts));
    }

    private static byte[] sha256(String text) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by every Java platform", e);
        }
    }
}
