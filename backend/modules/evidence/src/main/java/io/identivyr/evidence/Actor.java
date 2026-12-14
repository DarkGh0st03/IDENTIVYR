package io.identivyr.evidence;

import java.util.Objects;

/**
 * Who caused an event.
 *
 * @param type kind of identity
 * @param id stable identifier of the identity in its authority, for example the {@code sub} of an
 *     admin access token; never a display name, e-mail address or credential (SR-028)
 */
public record Actor(ActorType type, String id) {

    public Actor {
        Objects.requireNonNull(type, "type");
        Text.require(id, "actor id", 256);
    }

    public static Actor human(String id) {
        return new Actor(ActorType.HUMAN, id);
    }

    public static Actor system(String id) {
        return new Actor(ActorType.SYSTEM, id);
    }
}
