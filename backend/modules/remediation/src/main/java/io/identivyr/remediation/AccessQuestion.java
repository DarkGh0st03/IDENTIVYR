package io.identivyr.remediation;

import java.util.Comparator;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * One permission inside one namespace, as Kubernetes itself is asked about it ({@code SubjectAccessReview.resourceAttributes}).
 *
 * @param apiGroup empty for the core group
 * @param subresource empty for the resource itself
 * @param name the object's name, empty for a permission that is not limited to names
 */
public record AccessQuestion(String apiGroup, String resource, String subresource, String verb, String name)
        implements Comparable<AccessQuestion> {

    private static final Pattern TEXT = Pattern.compile("[!-~]{0,253}");
    private static final Comparator<AccessQuestion> ORDER = Comparator.comparing(AccessQuestion::apiGroup)
            .thenComparing(AccessQuestion::resource).thenComparing(AccessQuestion::subresource)
            .thenComparing(AccessQuestion::verb).thenComparing(AccessQuestion::name);

    public AccessQuestion {
        for (String value : new String[] {apiGroup, resource, subresource, verb, name}) {
            if (!TEXT.matcher(Objects.requireNonNull(value, "a part of the question is missing")).matches()) {
                throw new IllegalArgumentException("a part of the question is not printable ASCII, or is too long");
            }
        }
        if (resource.isEmpty() || verb.isEmpty()) {
            throw new IllegalArgumentException("a question names a resource and a verb");
        }
    }

    @Override
    public int compareTo(AccessQuestion other) {
        return ORDER.compare(this, other);
    }
}
