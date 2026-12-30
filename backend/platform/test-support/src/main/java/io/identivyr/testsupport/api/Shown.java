package io.identivyr.testsupport.api;

import java.util.Arrays;
import java.util.Collection;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/** What the {@link ShowsApi} of the test classes promise, and what is missing. */
public final class Shown {

    private Shown() {
    }

    static Set<String> missing(ApiDescription description, ShowsApi shows, Set<String> seen) {
        Set<String> out = promised(description, shows);
        out.removeAll(seen);
        return out;
    }

    /** An exception for something that came, or that the description does not have. */
    static Set<String> superfluous(ApiDescription description, ShowsApi shows, Set<String> seen) {
        Set<String> of = asked(description, shows);
        Set<String> out = new TreeSet<>();
        Arrays.stream(shows.except()).filter(e -> seen.containsAll(expanded(of, e))).forEach(out::add);
        return out;
    }

    /** What the class promises to show. */
    static Set<String> promised(ApiDescription description, ShowsApi shows) {
        Set<String> out = asked(description, shows);
        for (String except : shows.except()) {
            out.removeAll(expanded(out, except));
        }
        return out;
    }

    /** What the description has and no class promises to show. A route that nobody names is there with all it has. */
    public static Set<String> byNobody(ApiDescription description, Collection<ShowsApi> all) {
        Set<String> out = description.all();
        all.forEach(shows -> out.removeAll(promised(description, shows)));
        return out;
    }

    private static Set<String> asked(ApiDescription description, ShowsApi shows) {
        Set<String> out = new TreeSet<>();
        Arrays.stream(shows.value()).forEach(route -> out.addAll(description.all(route)));
        out.removeIf(part -> part.matches("[A-Z]+ /\\S* [45][0-9]{2}"));
        Set<String> all = description.all();
        for (String also : shows.also()) {
            Set<String> parts = expanded(all, also);
            if (parts.isEmpty()) {
                throw new IllegalArgumentException("the description does not have " + also);
            }
            out.addAll(parts);
        }
        return out;
    }

    private static Set<String> expanded(Set<String> all, String name) {
        Pattern pattern = Pattern.compile(Pattern.quote(name).replace("*", "\\E.*\\Q"));
        Set<String> out = new TreeSet<>(all);
        out.removeIf(part -> !pattern.matcher(part).matches());
        return out;
    }
}
