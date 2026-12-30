package io.identivyr.access.kubernetes;

import io.identivyr.access.AccessQuery;
import io.identivyr.access.AccessQuery.Action;
import io.identivyr.access.AccessQuery.Resource;
import io.identivyr.access.AccessQuery.Subject;
import io.identivyr.access.EntityRef;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * What a request asks the API server for, with the attributes RBAC sees: either a resource or a URL that is not a
 * resource. {@code apiGroup} is empty for the core group; every other attribute is {@code null} if the request
 * has none.
 *
 * <p>Without a namespace the question is about the whole cluster, and without a name about every object: an answer
 * "no" to "list pods" says nothing about one namespace. A verb for one object, asked without a name, is about any object:
 * it is not denied while a rule grants it for some name.
 *
 * <p>A {@code *} is not accepted: it is a rule, not a request.
 */
public record KubernetesRequest(String verb, String apiGroup, String resource, String subresource, String namespace, String name,
        String url) {

    static final String RESOURCE = "k8s.resource-request";
    static final String URL = "k8s.url";
    static final String USER = "k8s.user";
    static final String GROUP = "k8s.group";
    /** The verbs a request for a resource can have. Any other is a check the server makes beside the request, such as {@code bind}. */
    private static final Set<String> OF_REQUESTS = Set.of("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection");
    private static final Set<String> ON_MANY_OBJECTS = Set.of("list", "watch", "deletecollection");
    private static final Set<String> ACROSS_NAMESPACES = Set.of("list", "watch");
    /** The verbs that the server can compare with the empty name. {@code bind} and all others always carry one. */
    private static final Set<String> WITHOUT_NAME = Set.of("list", "watch", "create", "deletecollection", "escalate");
    /** The verbs of which the name does not reach the authorizer, or not on every way: see {@link #nameNotKnownWhenAuthorized}. */
    private static final Set<String> NAME_NOT_SEEN = Set.of("create", "deletecollection", "escalate");
    /** Constrained impersonation (1.36): {@code impersonate-on:<mode>:<verb>} is checked with the attributes of the request itself. */
    private static final String IMPERSONATE_ON = "impersonate-on:";
    private static final Set<String> HTTP_METHODS = Set.of("get", "head", "post", "put", "patch", "delete", "options", "connect", "trace");

    public KubernetesRequest {
        List<String> given = Stream.of(verb, apiGroup, resource, subresource, namespace, name, url).filter(v -> v != null).toList();
        if (given.stream().anyMatch(v -> v.contains("*") || v.length() > 1024 || v.chars().anyMatch(c -> c < 0x20 || c == 0x7f))) {
            throw new IllegalArgumentException("a request has no wildcard, no control character and no text above 1024 characters");
        }
        if (verb == null || verb.isBlank() || Stream.of(resource, subresource, namespace, name).anyMatch(v -> v != null && v.isBlank())) {
            throw new IllegalArgumentException("a request has a verb, and no blank attribute");
        }
        if (Stream.of(verb, apiGroup, resource, subresource).anyMatch(v -> v != null && !v.equals(v.toLowerCase(Locale.ROOT)))) {
            throw new IllegalArgumentException("verbs, API groups and resources are written in lower case, and compared as they are written");
        }
        if (url == null) {
            if (resource == null || apiGroup == null || resource.contains("/")) {
                throw new IllegalArgumentException("a request for a resource names its API group and its resource; a subresource is separate");
            }
            resourceRequest(underlying(verb), apiGroup, resource, subresource, namespace, name);
        } else if (!url.startsWith("/") || Stream.of(apiGroup, resource, subresource, namespace, name).anyMatch(v -> v != null)) {
            throw new IllegalArgumentException("a request for a URL has a path and no attribute of a resource");
        } else if (url.contains("?") || url.contains("#")) {
            throw new IllegalArgumentException("a request is authorized for its path: a URL has no query and no fragment");
        } else if (namesAResource(url)) {
            throw new IllegalArgumentException("the API server authorizes this path as a request for a resource: ask for the resource");
        }
    }

    /**
     * Refuses attributes that no request has. The API server derives them from the method and the path, and an answer about others
     * would be about nothing: "no" where the real request is allowed, or "yes" where it is not.
     */
    private static void resourceRequest(String verb, String apiGroup, String resource, String subresource, String namespace, String name) {
        if (HTTP_METHODS.contains(verb) && !OF_REQUESTS.contains(verb)) {
            throw new IllegalArgumentException("an HTTP method is not the verb of a request for a resource: POST is create, PUT is update, HEAD is get");
        }
        if (subresource != null && ON_MANY_OBJECTS.contains(verb)) {
            throw new IllegalArgumentException("a subresource belongs to one object: it is not listed, watched or deleted together");
        }
        ResourceScope scope = ResourceScope.of(apiGroup, resource);
        if (apiGroup.equals("core") || apiGroup.contains("/") || apiGroup.isEmpty() && scope == ResourceScope.NOT_KNOWN) {
            throw new IllegalArgumentException("not a resource of this API group: the core group is the empty name, and a group has no version");
        }
        switch (scope) {
            case NAMESPACE -> {
                // /api/v1/namespaces/a is in namespace a, but a namespace is created, and namespaces are listed, at
                // /api/v1/namespaces, where no RoleBinding grants. One is watched there, or at /api/v1/watch/namespaces/a.
                boolean inItself = namespace != null && namespace.equals(name);
                boolean ofTheCollection = subresource == null && (verb.equals("create") || ON_MANY_OBJECTS.contains(verb));
                if (ofTheCollection && namespace != null && !(inItself && verb.equals("watch"))) {
                    throw new IllegalArgumentException("namespaces are created, listed, watched and deleted together in no namespace");
                }
                if (!ofTheCollection && !inItself) {
                    throw new IllegalArgumentException("a request for one namespace names it, and is made in that namespace");
                }
            }
            case CLUSTER -> {
                // The one exception: who writes a RoleBinding is asked for "bind" on its ClusterRole, in the namespace of the binding.
                if (namespace != null && !(verb.equals("bind") && resource.equals("clusterroles"))) {
                    throw new IllegalArgumentException("this resource belongs to the whole cluster: a request for it has no namespace");
                }
            }
            case NAMESPACED -> {
                if (namespace == null && !ACROSS_NAMESPACES.contains(verb)) {
                    throw new IllegalArgumentException("this resource is in a namespace: only list and watch are possible without one");
                }
            }
            case NOT_KNOWN -> { }
        }
    }

    /**
     * As the API server tells them apart: something after {@code /api/<version>} or {@code /apis/<group>/<version>}
     * is a resource, whatever comes before it is not.
     */
    private static boolean namesAResource(String url) {
        int start = 0;
        while (start < url.length() && url.charAt(start) == '/') {
            start++;
        }
        String[] parts = RbacRule.withoutLast('/', url.substring(start)).split("/", -1);
        return parts[0].equals("api") && parts.length > 2 || parts[0].equals("apis") && parts.length > 3;
    }

    public static KubernetesRequest resource(String verb, String apiGroup, String resource, String subresource, String namespace,
            String name) {
        return new KubernetesRequest(verb, apiGroup, resource, subresource, namespace, name, null);
    }

    public static KubernetesRequest url(String verb, String url) {
        return new KubernetesRequest(verb, null, null, null, null, null, url);
    }

    /** "May this user make this request?" A ServiceAccount is asked for by its user name. */
    public AccessQuery askedFor(String source, String user) {
        EntityRef what = url != null ? new EntityRef(source, URL, url) : new EntityRef(source, RESOURCE,
                JsonStrings.write(Stream.of(apiGroup, resource, subresource, namespace, name).map(v -> v == null ? "" : v).toList()));
        return new AccessQuery(new Subject(new EntityRef(source, USER, user)), new Action(verb), new Resource(what));
    }

    static KubernetesRequest of(AccessQuery query) {
        EntityRef what = query.resource().ref();
        if (!query.subject().ref().type().equals(USER) || !query.subject().ref().source().equals(what.source())) {
            throw new IllegalArgumentException("the subject of a Kubernetes query is a user name of the same source");
        }
        if (what.type().equals(URL)) {
            return url(query.action().name(), what.nativeId());
        }
        Optional<List<String>> parts = what.type().equals(RESOURCE) ? JsonStrings.read(what.nativeId()) : Optional.empty();
        if (parts.isEmpty() || parts.get().size() != 5) {
            throw new IllegalArgumentException("the resource of a Kubernetes query is a request");
        }
        List<String> p = parts.get();
        return resource(query.action().name(), p.get(0), p.get(1), one(p.get(2)), one(p.get(3)), one(p.get(4)));
    }

    private static String one(String part) {
        return part.isEmpty() ? null : part;
    }

    /** The verb of the request that is made, also if the question is whether it may be made as somebody else. */
    private static String underlying(String verb) {
        return verb.startsWith(IMPERSONATE_ON) ? verb.substring(verb.lastIndexOf(':') + 1) : verb;
    }

    /**
     * The name in the question is not the one that the API server compares, or not on every way. POST creates an object
     * without telling its name, and so does {@code escalate}, which is checked while a role is written, if the role is
     * new; an apply or a PUT tells it. DELETE of a collection never tells it, not even with a field selector. So neither a
     * rule for this name nor one for the empty name decides the question. On a subresource the name is that of the
     * parent, and is known.
     */
    boolean nameNotKnownWhenAuthorized() {
        return name != null && subresource == null && NAME_NOT_SEEN.contains(underlying(verb));
    }

    /**
     * The names that the server compares with a rule, one after the other: the one in the question, and for a signer also
     * its domain with {@code /*}. A question about the node of the ServiceAccount itself is asked for {@code *}, whatever the node.
     */
    List<String> comparedNames() {
        if (verb.equals("impersonate:associated-node")) {
            return List.of("*");
        }
        return apiGroup.equals("certificates.k8s.io") && resource.equals("signers") && name != null
                ? List.of(name, name.split("/", 2)[0] + "/*") : name == null ? List.of() : List.of(name);
    }

    /** The API server receives this without a name, and compares the empty one: a rule for the name "" covers it. */
    boolean sentWithoutName() {
        return name == null && subresource == null && WITHOUT_NAME.contains(underlying(verb));
    }

    /**
     * The question names no object, but a request does or can: always for {@code get} and for a subresource, and for
     * {@code create} when an object is applied. A rule restricted to names then grants some of what is asked. The
     * verbs of a whole collection take no name, and no subresource either.
     */
    boolean couldNameAnObject() {
        return name == null && !ON_MANY_OBJECTS.contains(underlying(verb));
    }

    /** The request for a whole collection that is never compared with a name, not even with one in its selector. */
    static boolean neverNamed(String verb) {
        return ON_MANY_OBJECTS.contains(underlying(verb)) && NAME_NOT_SEEN.contains(underlying(verb));
    }

    /** Nothing says whether the resource is namespaced. */
    boolean scopeNotKnown() {
        return url == null && ResourceScope.of(apiGroup, resource) == ResourceScope.NOT_KNOWN;
    }

    /** Asked without a namespace, although a real request may need one, and be granted there. */
    boolean couldNeedANamespace() {
        return scopeNotKnown() && namespace == null && !ACROSS_NAMESPACES.contains(underlying(verb));
    }

    /** A client can send any word as the method, and the server passes it on: {@code LIST /metrics} is answered. */
    boolean unusualMethod() {
        return url != null && !HTTP_METHODS.contains(underlying(verb));
    }
}
