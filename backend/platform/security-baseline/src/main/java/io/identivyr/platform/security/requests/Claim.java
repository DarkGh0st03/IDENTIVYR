package io.identivyr.platform.security.requests;

/** What a request is, before anything else looks at it, and whom it counts for. {@code who} is null for an address. */
public record Claim(Kind kind, String who) {

    public enum Kind {
        /** Never refused and never counted: a few bytes from memory, or the question whether the program is alive. */
        OPEN,
        /** A file for anybody. Not counted, but whoever reads a long one slowly holds a thread, so few at the same time. */
        FILE,
        /** Asked without signing in, by whoever watches the program. */
        PROBE,
        /** From somebody who has not signed in. */
        STRANGER,
        /** Says who it is from, and that cannot be checked now. */
        UNVERIFIABLE,
        /** From a person who has signed in. */
        PERSON,
        /** A person who has signed in stops something. */
        STOP,
        /** Somebody comes back from the identity provider, which has to be asked. */
        RETURN
    }

    public static Claim of(Kind kind) {
        return new Claim(kind, null);
    }
}
