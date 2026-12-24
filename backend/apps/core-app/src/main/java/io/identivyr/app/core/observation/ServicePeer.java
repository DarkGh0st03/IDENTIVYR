package io.identivyr.app.core.observation;

import java.util.List;
import java.util.function.Predicate;
import org.springframework.http.HttpMethod;

/**
 * Another service that may use the service listener, contributed by the part of the core that serves it, so that the
 * listener does not depend on who uses it.
 *
 * @param role the role of this service, and of nobody else
 * @param isPeer whether a service identity is this service; never true for a read plane
 * @param routes the only requests it may make
 */
public record ServicePeer(String role, Predicate<String> isPeer, List<Route> routes) {

    /** @param pattern a path pattern of the request matcher */
    public record Route(HttpMethod method, String pattern) {
    }

    public ServicePeer {
        routes = List.copyOf(routes);
        if (role.equals(ObservationIngestConfiguration.READ_PLANE)) {
            throw new IllegalArgumentException("the role of the read plane is not for another service");
        }
    }
}
