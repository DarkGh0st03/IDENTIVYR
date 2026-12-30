package io.identivyr.governance;

import java.util.List;
import java.util.SortedSet;

/**
 * A resource that somebody gave one or more classes to (FR-010). The declaration is believed, not verified.
 *
 * @param type a kind that a Kubernetes workload can cite, or the type of an observed object
 * @param place where the name is unique: a namespace, a database, or a database and a schema; empty if everywhere
 */
public record DeclaredResource(String source, String type, List<String> place, String name, SortedSet<String> classes) {

    public static final String CRITICAL = "critical";
    public static final String PERSONAL_DATA = "personal-data";
    public static final String ORDINARY = "ordinary";
}
