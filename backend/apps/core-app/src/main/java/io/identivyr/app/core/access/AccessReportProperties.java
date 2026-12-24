package io.identivyr.app.core.access;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The one query of an {@code access-report} (M2-4): given on the command line, never by the configuration of the product.
 *
 * @param user the user name as the API server sees it; a ServiceAccount is {@code system:serviceaccount:<namespace>:<name>}
 * @param declaredGroups the hypothesis of this query, as a JSON array of names; absent for "not declared", {@code []} for "none"
 * @param apiGroup empty for the core group; it has to be given with a resource, because a forgotten group is another resource
 * @param url a path that is not a resource; then no attribute of a resource may be given
 */
@ConfigurationProperties("identivyr.access-report")
public record AccessReportProperties(String source, String user, String declaredGroups, String verb, String apiGroup, String resource,
        String subresource, String namespace, String name, String url) {
}
