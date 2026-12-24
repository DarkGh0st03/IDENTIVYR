package io.identivyr.access.kubernetes;

import io.identivyr.access.kubernetes.GoldenCases.Answer;
import io.identivyr.access.kubernetes.GoldenCases.Binding;
import io.identivyr.access.kubernetes.GoldenCases.Case;
import io.identivyr.access.kubernetes.GoldenCases.Rbac;
import io.identivyr.access.kubernetes.GoldenCases.Request;
import io.identivyr.access.kubernetes.GoldenCases.Role;
import io.identivyr.access.kubernetes.GoldenCases.Rule;
import java.util.EnumSet;
import java.util.Set;

/**
 * The matching rules written once in test code, only to find out whether the golden cases can tell a wrong
 * rule from a right one. <strong>Not the evaluator of M2-4, and not a start of it:</strong> it has no coverage, no
 * currency, no witness and no bound. The evaluator was written from ADR-048 and shares nothing with this class.
 */
final class MatchingRules {

    /** One mistake at a time. */
    enum Mistake {
        NAMESPACE_IGNORED, ROLE_BINDING_GRANTS_CLUSTER_SCOPE, ROLE_BINDING_GRANTS_URLS, NAMES_IGNORED, NAMES_IGNORED_WITHOUT_A_NAME,
        VERB_WILDCARD_IGNORED, API_GROUP_IGNORED, CORE_GROUP_IS_ANY, GROUP_WILDCARD_IGNORED, RESOURCE_WILDCARD_IGNORED,
        RESOURCE_WILDCARD_WITHOUT_SUBRESOURCES, RESOURCE_GRANTS_SUBRESOURCES, SUBRESOURCE_GRANTS_RESOURCE, ANY_SUFFIX_IGNORED,
        ANY_SUFFIX_GRANTS_RESOURCE, RESOURCE_STAR_IS_A_PREFIX, URL_PREFIX_IGNORED, EVERY_URL_IS_A_PREFIX, URL_PREFIX_INCLUDES_ITS_PARENT,
        RESOURCES_GRANT_URLS, RULES_COMBINED, FIRST_RULE_ONLY, SUBJECT_KIND_IGNORED, GROUPS_IGNORED, SERVICE_ACCOUNT_NAMESPACE_IGNORED,
        SERVICE_ACCOUNT_BY_USER_NAME_IGNORED, ROLE_KIND_IGNORED, ROLE_NAMESPACE_IGNORED, UNKNOWN_GROUPS_ARE_NO_GROUPS,
        UNKNOWN_GROUPS_DENIED_WITHOUT_A_GROUP_GRANT, UNKNOWN_GROUPS_BEFORE_THE_NAME, NODES_DECIDED, MASTERS_DECIDED,
        EMPTY_NAME_IGNORED, EMPTY_NAME_IS_ANY, NO_NAME_ASKED_IS_A_DENIAL, NO_NAMESPACE_ASKED_IS_A_DENIAL,
        NAME_OF_CREATE_COMPARED
    }

    private final Rbac rbac;
    private final Set<Mistake> mistakes = EnumSet.noneOf(Mistake.class);

    MatchingRules(Rbac rbac, Mistake... mistakes) {
        this.rbac = rbac;
        this.mistakes.addAll(Set.of(mistakes));
    }

    private boolean is(Mistake m) {
        return mistakes.contains(m);
    }

    Answer answer(Case c) {
        if (c.user().startsWith("system:node:") && !is(Mistake.NODES_DECIDED)
                || c.groups().contains("system:masters") && !is(Mistake.MASTERS_DECIDED)) {
            return Answer.UNKNOWN;
        }
        boolean throughAnUnknownGroup = false;
        boolean confirmed = false;
        boolean forSomeName = false;
        for (Binding b : rbac.bindings()) {
            if (!grants(b, c.request(), false)) {
                forSomeName |= applies(b, c) && grants(b, c.request(), true);
                continue;
            }
            if (applies(b, c)) {
                confirmed = true;
            } else if (b.subjectKind().equals("Group") && !b.subject().startsWith("system:")) {
                throughAnUnknownGroup = true;
            }
        }
        if (!c.groupsKnown() && is(Mistake.UNKNOWN_GROUPS_BEFORE_THE_NAME)) {
            return Answer.UNKNOWN;
        }
        if (confirmed) {
            return Answer.CONFIRMED;
        }
        if (forSomeName && !is(Mistake.NO_NAME_ASKED_IS_A_DENIAL) || namespaceMissing(c.request()) && !is(Mistake.NO_NAMESPACE_ASKED_IS_A_DENIAL)) {
            return Answer.UNKNOWN;
        }
        // The user could be in system:masters, whatever the bindings say.
        boolean open = is(Mistake.UNKNOWN_GROUPS_DENIED_WITHOUT_A_GROUP_GRANT) ? throughAnUnknownGroup : !is(Mistake.UNKNOWN_GROUPS_ARE_NO_GROUPS);
        return !c.groupsKnown() && open ? Answer.UNKNOWN : Answer.DENIED;
    }

    private boolean applies(Binding b, Case c) {
        String account = "system:serviceaccount:";
        if (is(Mistake.SUBJECT_KIND_IGNORED) && (b.subject().equals(c.user()) || c.groups().contains(b.subject()))) {
            return true;
        }
        return switch (b.subjectKind()) {
            case "User" -> b.subject().equals(c.user())
                    && !(is(Mistake.SERVICE_ACCOUNT_BY_USER_NAME_IGNORED) && c.user().startsWith(account));
            case "Group" -> c.groups().contains(b.subject()) && !is(Mistake.GROUPS_IGNORED);
            case "ServiceAccount" -> c.user().equals(account + b.subjectNamespace() + ":" + b.subject())
                    || is(Mistake.SERVICE_ACCOUNT_NAMESPACE_IGNORED) && c.user().startsWith(account) && c.user().endsWith(":" + b.subject());
            default -> false;
        };
    }

    /** Only for the custom resources of these tests: whether they are namespaced is what nobody knows. */
    private static boolean namespaceMissing(Request q) {
        return "widgets".equals(q.resource()) && q.namespace() == null && !Set.of("list", "watch").contains(q.verb());
    }

    /** @param someName whether it would be enough that a rule grants the request for some name that the request does not give */
    private boolean grants(Binding b, Request q, boolean someName) {
        if (b.namespace() != null) {
            if (q.url() != null) {
                if (!is(Mistake.ROLE_BINDING_GRANTS_URLS)) {
                    return false;
                }
            } else if (q.namespace() == null) {
                if (!is(Mistake.ROLE_BINDING_GRANTS_CLUSTER_SCOPE)) {
                    return false;
                }
            } else if (!q.namespace().equals(b.namespace()) && !is(Mistake.NAMESPACE_IGNORED)) {
                return false;
            }
        }
        var rules = rbac.rules().stream().filter(r -> refersTo(b, r.role())).toList();
        if (is(Mistake.FIRST_RULE_ONLY)) {
            rules = rules.stream().limit(1).toList();
        }
        if (is(Mistake.RULES_COMBINED)) {
            return rules.stream().anyMatch(r -> verb(r, q)) && rules.stream().anyMatch(r -> target(r, q, someName));
        }
        return rules.stream().anyMatch(r -> verb(r, q) && target(r, q, someName));
    }

    private boolean refersTo(Binding b, Role r) {
        String namespace = b.roleKind().equals("Role") ? b.namespace() : null;
        return r.name().equals(b.role()) && (r.kind().equals(b.roleKind()) || is(Mistake.ROLE_KIND_IGNORED))
                && (java.util.Objects.equals(r.namespace(), namespace) || is(Mistake.ROLE_KIND_IGNORED)
                        || is(Mistake.ROLE_NAMESPACE_IGNORED) && r.kind().equals("Role"));
    }

    private boolean verb(Rule r, Request q) {
        return r.verbs().contains(q.verb()) || r.verbs().contains("*") && !is(Mistake.VERB_WILDCARD_IGNORED);
    }

    private boolean target(Rule r, Request q, boolean someName) {
        if (q.url() != null) {
            return r.urls().stream().anyMatch(u -> url(u, q.url())) || is(Mistake.RESOURCES_GRANT_URLS) && r.resources().contains("*");
        }
        boolean group = r.apiGroups().contains(q.apiGroup()) || is(Mistake.API_GROUP_IGNORED)
                || r.apiGroups().contains("*") && !is(Mistake.GROUP_WILDCARD_IGNORED)
                || r.apiGroups().contains("core") && is(Mistake.CORE_GROUP_IS_ANY);
        return group && name(r, q, someName) && r.resources().stream().anyMatch(x -> resource(x, q.resource(), q.subresource()));
    }

    /** What each verb is compared with was measured with real requests on kube-apiserver 1.37.0: ADR-048 decision 2.8. */
    private boolean name(Rule r, Request q, boolean someName) {
        if (r.names().isEmpty() || is(Mistake.NAMES_IGNORED) || r.names().contains("") && is(Mistake.EMPTY_NAME_IS_ANY)) {
            return true;
        }
        String verb = q.verb().replaceFirst("^impersonate-on:[^:]*:", "");
        boolean writesOrClears = q.subresource() == null && Set.of("create", "deletecollection", "escalate").contains(verb);
        if (q.name() == null) {
            boolean reads = q.subresource() == null && Set.of("list", "watch").contains(verb);
            boolean emptyIsSent = writesOrClears || reads;
            return is(Mistake.NAMES_IGNORED_WITHOUT_A_NAME) || r.names().contains("") && emptyIsSent && !is(Mistake.EMPTY_NAME_IGNORED)
                    || someName && !reads && !verb.equals("deletecollection");
        }
        if (writesOrClears && !is(Mistake.NAME_OF_CREATE_COMPARED)) {
            return someName && (r.names().contains(q.name()) || r.names().contains(""));
        }
        if (q.verb().equals("impersonate:associated-node")) {
            return r.names().contains("*");
        }
        return r.names().contains(q.name()) || q.resource().equals("signers")
                && r.names().contains(q.name().replaceFirst("/.*", "/*"));
    }

    private boolean url(String rule, String url) {
        if (rule.endsWith("*") && !is(Mistake.URL_PREFIX_IGNORED)) {
            String prefix = rule.substring(0, rule.length() - 1);
            return url.startsWith(prefix) || is(Mistake.URL_PREFIX_INCLUDES_ITS_PARENT) && prefix.equals(url + "/");
        }
        return rule.equals(url) || is(Mistake.EVERY_URL_IS_A_PREFIX) && url.startsWith(rule);
    }

    private boolean resource(String rule, String resource, String sub) {
        if (rule.equals("*")) {
            return !is(Mistake.RESOURCE_WILDCARD_IGNORED) && (sub == null || !is(Mistake.RESOURCE_WILDCARD_WITHOUT_SUBRESOURCES));
        }
        if (sub == null) {
            return rule.equals(resource) || is(Mistake.SUBRESOURCE_GRANTS_RESOURCE) && rule.startsWith(resource + "/")
                    || is(Mistake.ANY_SUFFIX_GRANTS_RESOURCE) && rule.startsWith("*/");
        }
        return rule.equals(resource + "/" + sub) || rule.equals("*/" + sub) && !is(Mistake.ANY_SUFFIX_IGNORED)
                || is(Mistake.RESOURCE_GRANTS_SUBRESOURCES) && rule.equals(resource)
                || is(Mistake.RESOURCE_STAR_IS_A_PREFIX) && rule.equals(resource + "/*");
    }
}
