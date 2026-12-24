package io.identivyr.access;

import static io.identivyr.access.InvalidAccessResultException.require;

import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

/**
 * "Can this subject perform this action on this resource?" The subject is a principal of a source, never a
 * person: answers about a person are composed in the core from the answers about each principal (ADR-046).
 */
public record AccessQuery(Subject subject, Action action, Resource resource) {

    public record Subject(EntityRef ref) {
        public Subject {
            Objects.requireNonNull(ref, "subject");
        }
    }

    /** An action in the vocabulary of the target, for example {@code get} or {@code SELECT}. */
    public record Action(String name) {
        public Action {
            require(name != null && !name.isBlank(), "an action needs a name");
        }
    }

    public record Resource(EntityRef ref) {
        public Resource {
            Objects.requireNonNull(ref, "resource");
        }
    }

    public AccessQuery {
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(resource, "resource");
    }

    List<String> parts() {
        return Stream.of(subject.ref().parts(), List.of(action.name()), resource.ref().parts()).flatMap(List::stream).toList();
    }
}
