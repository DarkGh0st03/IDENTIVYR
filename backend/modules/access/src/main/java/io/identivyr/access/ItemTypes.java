package io.identivyr.access;

import java.util.Collection;
import java.util.Collections;
import java.util.SortedSet;
import java.util.TreeSet;

/**
 * The types of objects and of relationships an evaluator reads of a source. It stands beside the code that reads them: what is
 * not listed is never looked at, and an evaluator given a source without one of its types must fail, because nothing follows
 * from what was not loaded.
 */
public record ItemTypes(SortedSet<String> objects, SortedSet<String> relationships) {

    public ItemTypes {
        objects = Collections.unmodifiableSortedSet(new TreeSet<>(objects));
        relationships = Collections.unmodifiableSortedSet(new TreeSet<>(relationships));
    }

    public static ItemTypes of(Collection<String> objects, Collection<String> relationships) {
        return new ItemTypes(new TreeSet<>(objects), new TreeSet<>(relationships));
    }

    public boolean covers(ItemTypes needed) {
        return objects.containsAll(needed.objects) && relationships.containsAll(needed.relationships);
    }
}
