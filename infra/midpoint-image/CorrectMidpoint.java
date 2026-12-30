import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.JarFile;
import java.util.jar.Manifest;
import java.util.regex.Pattern;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Replaces libraries inside {@code midpoint.jar} with corrected releases of the same libraries. Nothing else changes.
 *
 * <p>Every new library must replace exactly one library of the jar, and no library of the same families may be left
 * at another version: otherwise the build stops. The classes of the Spring Boot loader, which are not a library of
 * their own inside the jar, come from the same release.
 *
 * <p>The producer signs the jar. The signature does not cover a changed jar, so it is removed, not replaced: midPoint
 * then reports an unofficial build, which is what this is. Nothing here must make it look official.
 */
class CorrectMidpoint {
    private static final String LIBRARIES = "BOOT-INF/lib/";
    private static final String LOADER = "org/springframework/boot/loader/";
    private static final Pattern VERSIONED = Pattern.compile("(.+?)-(\\d[^/]*)\\.jar");
    private static final Pattern FAMILIES = Pattern.compile("(spring-boot|tomcat-embed)(-.*)?");

    public static void main(String[] arguments) throws IOException {
        Path original = Path.of(arguments[0]);
        Path corrected = Path.of(arguments[2]);
        Map<String, Path> libraries = new HashMap<>();
        Path loader = null;
        try (var files = Files.newDirectoryStream(Path.of(arguments[1]), "*.jar")) {
            for (Path file : files) {
                String artifact = artifact(file.getFileName().toString());
                if (artifact.equals("spring-boot-loader")) {
                    loader = file;
                } else {
                    libraries.put(artifact, file);
                }
            }
        }
        if (loader == null || libraries.isEmpty()) {
            throw new IllegalStateException("No corrected libraries, or no loader, in " + arguments[1]);
        }
        try (ZipFile source = new ZipFile(original.toFile()); ZipFile loaderClasses = new ZipFile(loader.toFile());
                ZipOutputStream target = new ZipOutputStream(Files.newOutputStream(corrected))) {
            Map<String, String> renamed = renamed(source, libraries);
            sameLoaderClasses(source, loaderClasses);
            for (var entries = source.entries(); entries.hasMoreElements();) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (signature(name)) {
                    continue;
                }
                byte[] content;
                if (name.equals(JarFile.MANIFEST_NAME)) {
                    content = manifest(read(source, entry), version(libraries.get("spring-boot")));
                } else if (renamed.containsKey(name)) {
                    content = Files.readAllBytes(libraries.get(artifact(name.substring(LIBRARIES.length()))));
                } else if (name.startsWith(LOADER) && !entry.isDirectory()) {
                    content = read(loaderClasses, loaderClasses.getEntry(name));
                } else if (name.equals("BOOT-INF/classpath.idx") || name.equals("BOOT-INF/layers.idx")) {
                    content = index(read(source, entry), renamed);
                } else {
                    content = read(source, entry);
                }
                write(target, entry, renamed.getOrDefault(name, name), content);
            }
        }
    }

    /** Old entry name to new entry name, one for each new library. */
    private static Map<String, String> renamed(ZipFile source, Map<String, Path> libraries) {
        Map<String, String> renamed = new HashMap<>();
        Set<String> found = new HashSet<>();
        for (var entries = source.entries(); entries.hasMoreElements();) {
            String name = entries.nextElement().getName();
            if (!name.startsWith(LIBRARIES) || !name.endsWith(".jar")) {
                continue;
            }
            String file = name.substring(LIBRARIES.length());
            var parts = VERSIONED.matcher(file);
            String artifact = parts.matches() ? parts.group(1) : file;
            Path library = libraries.get(artifact);
            if (library != null) {
                if (!found.add(artifact)) {
                    throw new IllegalStateException("Two libraries named " + artifact);
                }
                renamed.put(name, LIBRARIES + library.getFileName());
                System.out.println(file + " -> " + library.getFileName());
            } else if (FAMILIES.matcher(artifact).matches()) {
                throw new IllegalStateException(file + " has no corrected release");
            }
        }
        if (!found.equals(libraries.keySet())) {
            throw new IllegalStateException("Not in the jar: " + libraries.keySet().stream().filter(a -> !found.contains(a)).toList());
        }
        return renamed;
    }

    private static void sameLoaderClasses(ZipFile source, ZipFile loader) {
        if (!loaderClasses(source).equals(loaderClasses(loader))) {
            throw new IllegalStateException("The loader of the corrected release has other classes");
        }
    }

    private static Set<String> loaderClasses(ZipFile file) {
        Set<String> names = new HashSet<>();
        for (var entries = file.entries(); entries.hasMoreElements();) {
            ZipEntry entry = entries.nextElement();
            if (entry.getName().startsWith(LOADER) && !entry.isDirectory()) {
                names.add(entry.getName());
            }
        }
        return names;
    }

    /** The producer's signature. {@code META-INF/BOOT.SF} is not one: it makes Java check the signed libraries inside. */
    private static boolean signature(String name) {
        return name.matches("META-INF/[^/]+\\.(SF|RSA|DSA|EC)") && !name.equals("META-INF/BOOT.SF");
    }

    private static byte[] manifest(byte[] content, String springBoot) throws IOException {
        Manifest manifest = new Manifest(new ByteArrayInputStream(content));
        manifest.getEntries().clear(); // the digests that the signature covered
        Attributes main = manifest.getMainAttributes();
        main.putValue("Spring-Boot-Version", springBoot);
        main.putValue("Modified-By", "IDENTIVYR, libraries replaced, not a build of the producer");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        manifest.write(out);
        return out.toByteArray();
    }

    private static byte[] index(byte[] content, Map<String, String> renamed) {
        String text = new String(content, StandardCharsets.UTF_8);
        for (var change : renamed.entrySet()) {
            String old = "\"" + change.getKey() + "\"";
            if (!text.contains(old)) {
                throw new IllegalStateException(change.getKey() + " is not in the index");
            }
            text = text.replace(old, "\"" + change.getValue() + "\"");
        }
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** With the method of the original entry: Spring Boot reads the libraries inside only if they are stored. */
    private static void write(ZipOutputStream target, ZipEntry original, String name, byte[] content) throws IOException {
        ZipEntry entry = new ZipEntry(name);
        entry.setTimeLocal(original.getTimeLocal());
        entry.setMethod(original.getMethod());
        if (original.getMethod() == ZipEntry.STORED) {
            CRC32 crc = new CRC32();
            crc.update(content);
            entry.setSize(content.length);
            entry.setCrc(crc.getValue());
        }
        target.putNextEntry(entry);
        target.write(content);
        target.closeEntry();
    }

    private static byte[] read(ZipFile file, ZipEntry entry) throws IOException {
        try (var in = file.getInputStream(entry)) {
            return in.readAllBytes();
        }
    }

    private static String artifact(String file) {
        var parts = VERSIONED.matcher(file);
        if (!parts.matches()) {
            throw new IllegalStateException("No version in " + file);
        }
        return parts.group(1);
    }

    private static String version(Path library) {
        var parts = VERSIONED.matcher(library.getFileName().toString());
        if (!parts.matches()) {
            throw new IllegalStateException("No version in " + library);
        }
        return parts.group(2);
    }
}
