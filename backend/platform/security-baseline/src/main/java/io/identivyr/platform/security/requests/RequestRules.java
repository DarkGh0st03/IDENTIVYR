package io.identivyr.platform.security.requests;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

/** What each program knows and the limits do not: who is asking, and how to say no. */
public interface RequestRules {

    /** Decided without reading the body. */
    Claim claim(HttpServletRequest request);

    /**
     * A request with a body from somebody who has not signed in. True if it was answered here, because the program would
     * read the body before it refuses.
     */
    boolean refusedWithBody(HttpServletRequest request, HttpServletResponse response) throws IOException;

    /** The answer to a request that was too many: status 429 and {@code Retry-After} are already there. */
    void tooMany(HttpServletRequest request, HttpServletResponse response, Claim claim) throws IOException;
}
