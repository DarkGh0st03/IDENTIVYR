package io.identivyr.remediation;

import io.identivyr.remediation.VerificationResult.Condition;
import io.identivyr.remediation.VerificationResult.Evidence;
import io.identivyr.remediation.VerificationResult.Status;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;

/**
 * What a role gave inside the namespace of its binding, as questions for the cluster (V2 of ADR-054), and what the
 * questions leave out.
 *
 * @param questions distinct and sorted, at most {@link #MAX_QUESTIONS}
 * @param gaps why a "no" to every question would not mean that the whole role is gone; empty if it would
 */
public record RolePermissions(List<AccessQuestion> questions, Set<Gap> gaps) {

    public static final int MAX_QUESTIONS = 50;

    /** Why the questions do not cover the role. */
    public enum Gap {
        /** A rule has a wildcard. It is asked as written, but it also stands for names that nobody can list. */
        WILDCARD,
        /** The role gives more permissions than are asked. */
        TOO_MANY,
        /** A rule has a value that cannot be asked. */
        NOT_EXPRESSIBLE,
        /** No rule gives anything in a namespace: there is nothing to ask. */
        NOTHING_TO_ASK,
        /** The rules of the role were not completely observed before the change. */
        RULES_UNKNOWN,
        /** After the change the role does not have the same rules any more, or it is gone. */
        RULES_CHANGED,
        /**
         * Another binding gives the account a part of the role on single objects by name. A question without a name does not
         * find it: the cluster answers "no", and the account still reaches that object.
         */
        NAMED_ACCESS_LEFT,
        /** What other bindings give the account was not completely observed after the change, so the above may be true. */
        OTHER_BINDINGS_UNKNOWN
    }

    /** A rule of a Role or a ClusterRole, as observed. {@code nonResourceURLs} are left out: a RoleBinding never grants them. */
    public record Rule(List<String> apiGroups, List<String> resources, List<String> verbs, List<String> resourceNames) {
        public Rule {
            apiGroups = List.copyOf(apiGroups);
            resources = List.copyOf(resources);
            verbs = List.copyOf(verbs);
            resourceNames = List.copyOf(resourceNames);
        }

        /** Whether this rule is limited to names, and on them gives something that the question, which has no name, asks. */
        boolean givesByName(AccessQuestion question) {
            return !resourceNames.isEmpty() && question.name().isEmpty() && matches(apiGroups, question.apiGroup())
                    && matches(verbs, question.verb())
                    && (matches(resources, question.subresource().isEmpty() ? question.resource() : question.resource() + "/" + question.subresource())
                            || !question.subresource().isEmpty() && resources.contains("*/" + question.subresource()));
        }

        private static boolean matches(List<String> values, String asked) {
            return values.contains("*") || values.contains(asked);
        }
    }

    /** What the cluster said. */
    public enum Answer { ALLOWED, DENIED, UNKNOWN }

    public RolePermissions {
        questions = List.copyOf(questions);
        gaps = Set.copyOf(gaps);
        if (questions.size() > MAX_QUESTIONS || !new ArrayList<>(new TreeSet<>(questions)).equals(questions)) {
            throw new IllegalArgumentException("the questions are at most " + MAX_QUESTIONS + ", distinct and sorted");
        }
        if (questions.isEmpty() && gaps.isEmpty()) {
            throw new IllegalArgumentException("a role about which nothing is asked is not covered");
        }
    }

    public static RolePermissions of(Collection<Rule> rules) {
        Set<Gap> gaps = EnumSet.noneOf(Gap.class);
        SortedSet<AccessQuestion> questions = new TreeSet<>();
        for (Rule rule : rules) {
            List<String> names = rule.resourceNames().isEmpty() ? List.of("") : rule.resourceNames();
            for (String group : rule.apiGroups()) {
                for (String resource : rule.resources()) {
                    for (String verb : rule.verbs()) {
                        if (group.contains("*") || resource.contains("*") || verb.contains("*")) {
                            gaps.add(Gap.WILDCARD);
                        }
                        for (String name : names) {
                            add(questions, gaps, group, resource, verb, name);
                        }
                    }
                }
            }
        }
        if (questions.isEmpty() && gaps.isEmpty()) {
            gaps.add(Gap.NOTHING_TO_ASK);
        }
        return new RolePermissions(List.copyOf(questions), gaps);
    }

    /** For a role whose rules are not known: nothing is asked, and nothing is concluded from it. */
    public static RolePermissions unknown() {
        return new RolePermissions(List.of(), Set.of(Gap.RULES_UNKNOWN));
    }

    /** The same questions, with one more reason why a "no" to all of them is not enough. */
    public RolePermissions with(Gap gap) {
        Set<Gap> all = EnumSet.of(gap);
        all.addAll(gaps);
        return new RolePermissions(questions, all);
    }

    /** Whether these rules give, on objects by name, a part of what is asked without a name ({@link Gap#NAMED_ACCESS_LEFT}). */
    public boolean partlyGivenByName(Collection<Rule> others) {
        return others.stream().anyMatch(rule -> questions.stream().anyMatch(rule::givesByName));
    }

    private static void add(SortedSet<AccessQuestion> questions, Set<Gap> gaps, String group, String resource, String verb, String name) {
        int slash = resource.indexOf('/');
        try {
            questions.add(new AccessQuestion(group, slash < 0 ? resource : resource.substring(0, slash),
                    slash < 0 ? "" : resource.substring(slash + 1), verb, name));
        } catch (IllegalArgumentException e) {
            gaps.add(Gap.NOT_EXPRESSIBLE);
        }
        if (questions.size() > MAX_QUESTIONS) {
            questions.removeLast();
            gaps.add(Gap.TOO_MANY);
        }
    }

    /**
     * The evidence for {@link Condition#ACCESS_REMOVED}: one for each question, and one more if the questions do not cover
     * the role. A question without an answer is undetermined; a "yes" is a violation whatever is left out.
     *
     * @param askedAt when the first question was asked
     */
    public List<Evidence> evidence(Map<AccessQuestion, Answer> answers, Instant askedAt) {
        Objects.requireNonNull(askedAt, "askedAt");
        List<Evidence> evidence = new ArrayList<>();
        for (AccessQuestion question : questions) {
            evidence.add(new Evidence(Condition.ACCESS_REMOVED, switch (answers.getOrDefault(question, Answer.UNKNOWN)) {
                case ALLOWED -> Status.VIOLATED;
                case DENIED -> Status.SATISFIED;
                case UNKNOWN -> Status.UNDETERMINED;
            }, askedAt));
        }
        if (!gaps.isEmpty()) {
            evidence.add(new Evidence(Condition.ACCESS_REMOVED, Status.UNDETERMINED, askedAt));
        }
        return evidence;
    }
}
