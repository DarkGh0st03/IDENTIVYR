package io.identivyr.access.kubernetes;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/** One rule of a role, and whether it covers a request. All conditions hold in one rule: rules are never combined. */
record RbacRule(List<String> verbs, List<String> apiGroups, List<String> resources, List<String> names, List<String> urls) {

    enum Covers {
        NO,
        YES,
        /** For the name asked for or for the empty one, and the API server may compare the other of the two. */
        ONLY_A_NAME,
        /** Only for names, and the question gives none although a request would. */
        NAME_NOT_GIVEN
    }

    /** Empty if a list cannot be read: a rule that is not understood is not a rule that grants nothing. */
    static Optional<RbacRule> of(Map<String, String> facts) {
        Optional<List<String>> verbs = list(facts, "verbs");
        Optional<List<String>> groups = list(facts, "api_groups");
        Optional<List<String>> resources = list(facts, "resources");
        Optional<List<String>> names = list(facts, "resource_names");
        Optional<List<String>> urls = list(facts, "non_resource_urls");
        // The API server accepts no rule without a verb.
        return verbs.isEmpty() || verbs.get().isEmpty() || groups.isEmpty() || resources.isEmpty() || names.isEmpty() || urls.isEmpty()
                ? Optional.empty() : Optional.of(new RbacRule(verbs.get(), groups.get(), resources.get(), names.get(), urls.get()));
    }

    /** A list the connector split over {@code name}, {@code name_2}, ...; an absent one is empty. */
    private static Optional<List<String>> list(Map<String, String> facts, String name) {
        if (!facts.containsKey(name)) {
            return facts.containsKey(name + "_2") ? Optional.empty() : Optional.of(List.of());
        }
        StringBuilder text = new StringBuilder(facts.get(name));
        for (int i = 2; facts.containsKey(name + "_" + i); i++) {
            text.append(facts.get(name + "_" + i));
        }
        return JsonStrings.read(text.toString());
    }

    Covers covers(KubernetesRequest q) {
        if (!any(verbs, q.verb())) {
            return Covers.NO;
        }
        if (q.url() != null) {
            return urls.stream().anyMatch(u -> url(u, q.url())) ? Covers.YES : Covers.NO;
        }
        if (!any(apiGroups, q.apiGroup()) || resources.stream().noneMatch(r -> resource(r, q))) {
            return Covers.NO;
        }
        if (names.isEmpty()) {
            return Covers.YES;
        }
        if (q.nameNotKnownWhenAuthorized()) {
            return names.contains(q.name()) || names.contains("") ? Covers.ONLY_A_NAME : Covers.NO;
        }
        if (q.comparedNames().stream().anyMatch(names::contains)) {
            return Covers.YES;
        }
        if (q.name() == null) {
            // The API server compares the name it was sent with each name of the rule, and "" is a name a rule can have.
            return q.sentWithoutName() && names.contains("") ? Covers.YES : q.couldNameAnObject() ? Covers.NAME_NOT_GIVEN : Covers.NO;
        }
        return Covers.NO;
    }

    /** About how many steps {@link #covers} takes: it reads whole lists, and a pattern of a path takes longer than a name. */
    int size(KubernetesRequest q) {
        return (verbs.size() + apiGroups.size() + resources.size() + names.size()) / 16 + (q.url() == null ? 0 : 3 * urls.size());
    }

    /** Whether it could let somebody impersonate an account; {@link #covers} decides whom. */
    boolean impersonatesAccounts() {
        return any(verbs, "impersonate") && any(resources, "serviceaccounts");
    }

    private static boolean any(List<String> rule, String asked) {
        return rule.contains("*") || rule.contains(asked);
    }

    /** {@code *} covers subresources too, {@code *}{@code /x} the subresource x of everything; {@code pods/*} is no wildcard. */
    private static boolean resource(String rule, KubernetesRequest q) {
        return rule.equals("*") || (q.subresource() == null ? rule.equals(q.resource())
                : rule.equals(q.resource() + "/" + q.subresource()) || rule.equals("*/" + q.subresource()));
    }

    /** Without this character at the end, however often it is there. Not by a pattern, which takes long for many of them elsewhere. */
    static String withoutLast(char c, String text) {
        int end = text.length();
        while (end > 0 && text.charAt(end - 1) == c) {
            end--;
        }
        return text.substring(0, end);
    }

    /** Only a {@code *} at the end is a wildcard, and it covers a prefix as it is written, slash included. */
    private static boolean url(String rule, String url) {
        return rule.endsWith("*") ? url.startsWith(withoutLast('*', rule)) : rule.equals(url);
    }
}
