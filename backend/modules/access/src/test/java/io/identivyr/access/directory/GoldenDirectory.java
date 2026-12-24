package io.identivyr.access.directory;

import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EntryResult;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** The directory and the 35 cases of the preparation of M2-8, and what the connector would have stored under each coverage. */
final class GoldenDirectory {

    record Case(String id, String principal, String group, boolean bracketed, Map<String, String> states, Outcome expected, String why) {
        @Override
        public String toString() {
            return id + " " + principal + " in " + group + ": " + why;
        }
    }

    static final List<String> SUBTREES = List.of("cn=users", "ou=corp", "ou=it", "ou=legacy");
    static final List<String[]> LINES = lines("directory.tsv");

    private GoldenDirectory() {
    }

    private static List<String[]> lines(String file) {
        try (InputStream in = GoldenDirectory.class.getResourceAsStream(file)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().filter(l -> !l.startsWith("#")).map(l -> l.split("\t")).toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static List<String[]> lines(String kind, List<String[]> from) {
        return from.stream().filter(l -> l[0].equals(kind)).toList();
    }

    static List<Case> cases() {
        return lines("golden-cases.tsv").stream().map(l -> {
            Map<String, String> states = new TreeMap<>();
            if (!l[4].equals("-")) {
                List.of(l[4].split(" ")).forEach(s -> states.put(s.split(":")[0], s.split(":")[1]));
            }
            Outcome expected = switch (l[5]) {
                case "MEMBER" -> Outcome.CONFIRMED;
                case "NOT_MEMBER" -> Outcome.DENIED;
                case "UNDETERMINABLE" -> Outcome.UNKNOWN;
                default -> throw new IllegalArgumentException(l[5]);
            };
            return new Case(l[0], l[1], l[2], l[3].equals("BRACKETED"), states, expected, l[6]);
        }).toList();
    }

    static String type(String principal) {
        return lines("account", LINES).stream().filter(l -> l[1].equals(principal)).findFirst().map(l -> switch (l[2]) {
            case "user" -> "ad.user";
            case "computer" -> "ad.computer";
            default -> "ad.foreign-security-principal";
        }).orElse("ad.group");
    }

    /** The groups Samba's {@code tokenGroups} returned for each account. */
    static Map<String, Set<String>> tokens() {
        Map<String, Set<String>> out = new TreeMap<>();
        lines("token", LINES).forEach(l -> out.put(l[1], new TreeSet<>(List.of(l[2].split(" ")))));
        return out;
    }

    /**
     * PARTIAL is about the member lists: that is what a member that cannot be represented causes. In a FUZZY run every
     * entry is complete, not eligible, and every item UNCERTAIN.
     */
    static DirectoryWorld world(boolean bracketed, Map<String, String> states) {
        DirectoryWorld w = new DirectoryWorld();
        EntryResult complete = bracketed ? EntryResult.COMPLETE_ELIGIBLE : EntryResult.COMPLETE_NOT_ELIGIBLE;
        for (String s : SUBTREES) {
            switch (states.getOrDefault(s, "COMPLETE")) {
                case "COMPLETE" -> w.cover(s, complete);
                case "PARTIAL" -> w.cover(s, complete).memberLists(s, EntryResult.PARTIAL);
                case "FAILED" -> w.cover(s, EntryResult.FAILED);
                case "NOT_COVERED" -> { }
                default -> throw new IllegalArgumentException(states.toString());
            }
        }
        Applicability seen = bracketed ? Applicability.CONTEMPORARY : Applicability.UNCERTAIN;
        Map<String, String> subtree = new TreeMap<>();
        for (String[] g : lines("group", LINES)) {
            subtree.put(g[1], g[2]);
            if (read(states, g[2])) {
                w.group(g[1], g[2], g[3].equals("domainlocal") ? "domain-local" : g[3], g[4].equals("true"));
            }
        }
        for (String[] a : lines("account", LINES)) {
            if (!a[2].equals("fsp") && read(states, a[3])) {
                (a[1].equals("off") ? w.disabled(type(a[1]), a[1], a[3]) : w.account(type(a[1]), a[1], a[3])).primary(type(a[1]), a[1], a[4], a[3], seen);
            }
        }
        for (String[] m : lines("member", LINES)) {
            if (!type(m[1]).equals("ad.foreign-security-principal") && read(states, subtree.get(m[2]))) {
                w.member(type(m[1]), m[1], m[2], subtree.get(m[2]), seen);
            }
        }
        return w.unresolvedEnds();
    }

    private static boolean read(Map<String, String> states, String subtree) {
        String s = states.getOrDefault(subtree, "COMPLETE");
        return s.equals("COMPLETE") || s.equals("PARTIAL");
    }
}
