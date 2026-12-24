package io.identivyr.access;

import static io.identivyr.access.InvalidAccessResultException.require;

import java.util.List;

/**
 * An entity named by a source: a principal, a group, a role, a resource. The three parts are the identity;
 * entities of different sources are never the same one, whatever their ids. No display name.
 */
public record EntityRef(String source, String type, String nativeId) {

    public EntityRef {
        require(source != null && !source.isBlank(), "an entity needs a source");
        require(type != null && !type.isBlank(), "an entity needs a type");
        require(nativeId != null && !nativeId.isBlank(), "an entity needs a native id");
    }

    List<String> parts() {
        return List.of(source, type, nativeId);
    }
}
