package io.identivyr.governance;

import io.identivyr.access.AccessResult;
import io.identivyr.access.EntityRef;
import io.identivyr.access.Reason;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * A divergence between the desired and the observed state, or a control that cannot see, with everything needed to
 * check it (ADR-051 §5). It authorizes nothing: whoever acts on it verifies the target again (ADR-043).
 *
 * @param object what it is about; {@code detail} says what is wrong with it
 * @param condition a digest of what is wrong, without runs or times: it changes when the divergence changes
 * @param evidence the observations it rests on, each with its run, age and partition
 * @param coverage the coverage entries the rule depends on for this source, as they were
 * @param qualifications reservations that travel with the finding
 * @param acceptance the exception that covers it now, if any: an accepted finding is still a finding
 */
public record Finding(FindingKey key, Rule rule, Severity severity, EntityRef object, Detail detail, String condition,
        List<Evidence> evidence, List<Facts.Coverage> coverage, Set<Reason> qualifications,
        Optional<Declarations.Acceptance> acceptance) {

    /** What is wrong: the observed side and the desired side, never merged. */
    public sealed interface Detail {
    }

    /** G01. */
    public record LeaverAccount(EntityRef person) implements Detail {
    }

    public enum OwnerProblem { NOT_DECLARED, OWNER_TERMINATED }

    /** G02. {@code declaredOwner} is empty when none is declared. */
    public record NoValidOwner(OwnerProblem problem, Optional<EntityRef> declaredOwner) implements Detail {
    }

    public enum PersonProblem {
        /** A current HR record says that the person left. */
        PERSON_TERMINATED,
        /** HR had a record of the person, and a complete reading no longer has it. */
        PERSON_NO_LONGER_IN_HR,
        /** HR never had a record with this identifier. */
        UNKNOWN_PERSON
    }

    /**
     * G02. A login role that is declared to be this person's, who is not there any more or never was.
     *
     * @param declaredPerson what the document says; nobody verified it, and it is not a correlation
     */
    public record PersonalRoleWithoutPerson(PersonProblem problem, EntityRef declaredPerson) implements Detail {
    }

    public enum BindingProblem {
        /** No approval has this source, namespace and name. */
        NOT_APPROVED,
        /** The binding grants another role than the approved one. */
        ROLE_DIFFERS,
        /** Same role, and at least one subject that is not approved. */
        SUBJECT_ADDED,
        /** Same role, and only fewer subjects than approved. */
        SUBJECT_MISSING
    }

    /** G03, of a RoleBinding or a ClusterRoleBinding. {@code observed} has every subject of the binding: it is what a correction (M4) would be about. */
    public record BindingDivergence(BindingProblem problem, Facts.Binding observed,
            Optional<Declarations.ApprovedBinding> approved) implements Detail {
    }

    /**
     * G03. The approved binding is not there. The object is the approval, see {@link GovernanceRules#approval}: there is no
     * native object. {@code namespace} is empty for a ClusterRoleBinding.
     */
    public record ApprovedBindingMissing(String type, String namespace, String name, Declarations.ApprovedBinding approved)
            implements Detail {
    }

    /** G04. The object is the member. {@code answer} is the evaluator's, with its derivation. */
    public record MemberNotAdmitted(EntityRef group, AccessResult answer) implements Detail {
    }

    /**
     * G04. The approved member of a group whose members are all listed is not one of them. The object is the approval, see
     * {@link GovernanceRules#approvedMember}.
     *
     * @param answer the evaluator's, that the account is not a member
     */
    public record ApprovedMemberMissing(EntityRef group, EntityRef member, AccessResult answer) implements Detail {
    }

    public enum GrantProblem {
        /** No approval names this role and member, or this object and grantee. */
        NOT_APPROVED,
        /** Approved, and the row gives more than was approved. */
        MORE_THAN_APPROVED
    }

    public enum ShortfallProblem {
        /** Nothing of what was approved is there. */
        MISSING,
        /** Only a part of what was approved is there. */
        PARTIAL
    }

    /** G08. {@code role} and {@code member} are the names that the approvals are compared with. */
    public record DatabaseMembershipDivergence(GrantProblem problem, DatabaseFacts.RoleMembership observed, String role, String member,
            Optional<DatabaseFacts.RoleOptions> approved) implements Detail {
    }

    /** G08. {@code grantee} is the name of the role, and empty for PUBLIC. */
    public record DatabaseGrantDivergence(GrantProblem problem, DatabaseFacts.PrivilegeGrant observed, DatabaseFacts.ObjectName on,
            String grantee, Optional<DatabaseFacts.Privileges> approved) implements Detail {
    }

    /** G08. The object is the approval. {@code observed} is what all the rows of the pair give together. */
    public record ApprovedDatabaseMembershipMissing(ShortfallProblem problem, String role, String member,
            DatabaseFacts.RoleOptions approved, DatabaseFacts.RoleOptions observed) implements Detail {
    }

    /** G08. The object is the approval. {@code grantee} is empty for PUBLIC. */
    public record ApprovedDatabaseGrantMissing(ShortfallProblem problem, DatabaseFacts.ObjectName on, String grantee,
            DatabaseFacts.Privileges approved, DatabaseFacts.Privileges observed) implements Detail {
    }

    public enum AccountProblem {
        /** The directory states no identifier of a person. */
        NO_IDENTIFIER,
        /** Its identifier is of nobody that the HR data ever had. */
        UNKNOWN_PERSON,
        /** The only person it leads to is no longer in the HR data. */
        PERSON_NO_LONGER_IN_HR,
        /** It is declared non-human, G02 does not look at it, and who answered for it has left. */
        OWNER_TERMINATED
    }

    /** G06. {@code declaredOwner} is given only with {@link AccountProblem#OWNER_TERMINATED}; no other problem names anybody. */
    public record AccountWithoutPerson(AccountProblem problem, Optional<EntityRef> declaredOwner) implements Detail {
        public AccountWithoutPerson {
            if (declaredOwner.isPresent() != (problem == AccountProblem.OWNER_TERMINATED)) {
                throw new IllegalArgumentException("only an owner who left is named");
            }
        }
    }

    /** One group, the account of the person that is a member of it, and the answer that says so. */
    public record GroupMembership(EntityRef group, EntityRef account, AccessResult answer) {
    }

    /** G07. The object is the person. {@code memberships} are two, in the order of the declared names of the groups. */
    public record IncompatibleMembership(String policy, List<GroupMembership> memberships) implements Detail {
        public IncompatibleMembership {
            memberships = List.copyOf(memberships);
            if (memberships.size() != 2) {
                throw new IllegalArgumentException("two groups are incompatible, not one or three");
            }
        }
    }

    public enum EntrustedProblem {
        /** A member of the group whom midPoint did not give the role. */
        NOT_GIVEN_BY_MIDPOINT,
        /** midPoint has the assignment only because it copied it from the directory: nobody decided it. */
        COPIED_FROM_DIRECTORY,
        /** midPoint gave the role to an active person who is not a member. */
        GIVEN_BUT_MISSING,
        /** An enabled account that midPoint decided to disable. */
        ENABLED_AGAINST_MIDPOINT,
        /** A disabled account that midPoint decided to enable. */
        DISABLED_AGAINST_MIDPOINT
    }

    /**
     * G09. The object is the account in the directory, or the person in midPoint if they have none.
     *
     * @param role midPoint's, whose decisions the members of the group follow
     * @param person midPoint's, if it says whose the account is. It is no person of the HR data.
     * @param answer the evaluator's about the account
     */
    public record EntrustedMembership(EntrustedProblem problem, EntityRef group, EntityRef role, Optional<EntityRef> account,
            Optional<EntityRef> person, Optional<AccessResult> answer) implements Detail {
    }

    /** G09. {@code midpointAccount} is what midPoint remembers of the account, with the state that it decided. */
    public record EntrustedAccount(EntrustedProblem problem, EntityRef midpointAccount, EntityRef person) implements Detail {
    }

    /**
     * G05. The object is the control on the source, see {@link GovernanceRules#control}.
     *
     * @param coverageProblems what is wrong with the coverage the control depends on, or with the evaluator it needs
     * @param objects how many objects could not be evaluated, by reason code; an object counts once per reason
     */
    public record ControlNotEvaluable(Rule control, Set<Reason> coverageProblems, SortedMap<String, Integer> objects)
            implements Detail {
        public ControlNotEvaluable {
            coverageProblems = Collections.unmodifiableSet(new TreeSet<>(coverageProblems));
            objects = Collections.unmodifiableSortedMap(new TreeMap<>(objects));
        }
    }

    /**
     * A credential or account that G10 judges against a declared policy. One axis of one account. It carries the state and
     * the violated policy, never a date: the history that keeps a finding keeps its evidence too, and a date there could not
     * be removed. Whoever needs the date reads credentials-report.
     *
     * @param axis which axis the finding is about
     * @param state what is wrong
     * @param maxAgeDays the declared maximum age, if any
     * @param expiryRequired whether the policy makes an expiry mandatory
     * @param warnBeforeDays the declared warning window, if any
     */
    public record CredentialOutOfPolicy(Axis axis, State state, Optional<Integer> maxAgeDays, boolean expiryRequired,
            Optional<Integer> warnBeforeDays) implements Detail {

        /** The axis the finding is about; it is also the related object of the key, so each axis is its own finding. */
        public enum Axis { ACCOUNT_EXPIRY, PASSWORD_EXPIRY, PASSWORD_AGE }

        /** What is wrong; the states of one axis exclude one another. */
        public enum State { EXPIRED, EXPIRING, EXPIRY_REQUIRED_BUT_NONE, OLDER_THAN_MAX_AGE }

        public CredentialOutOfPolicy {
            Objects.requireNonNull(axis, "axis");
            Objects.requireNonNull(state, "state");
            Objects.requireNonNull(maxAgeDays, "maxAgeDays");
            Objects.requireNonNull(warnBeforeDays, "warnBeforeDays");
        }
    }

    /**
     * One observation of the evidence, with the values the rule used and no others.
     *
     * @param role what it is in the argument, for example {@code account} or {@code person}
     */
    public record Evidence(String role, EntityRef object, Observed observed, SortedMap<String, String> values) {
        public Evidence {
            values = values.isEmpty() ? Collections.emptySortedMap() : Collections.unmodifiableSortedMap(new TreeMap<>(values));
        }

        static Evidence of(String role, EntityRef object, Observed observed, Map<String, String> values) {
            return new Evidence(role, object, observed, new TreeMap<>(values));
        }
    }

    public Finding {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(detail, "detail");
        Objects.requireNonNull(condition, "condition");
        evidence = List.copyOf(evidence);
        coverage = List.copyOf(coverage);
        qualifications = Collections.unmodifiableSet(new TreeSet<>(qualifications));
        Objects.requireNonNull(acceptance, "acceptance");
        if (detail instanceof ApprovedBindingMissing || detail instanceof ApprovedMemberMissing
                || detail instanceof ApprovedDatabaseMembershipMissing || detail instanceof ApprovedDatabaseGrantMissing) {
            // Perhaps nobody ever saw what is missing: what shows that it is not there is the reading that would have it.
            if (coverage.isEmpty() || !coverage.stream().allMatch(Facts.Coverage::clean)) {
                throw new IllegalArgumentException("an absence needs a complete and fresh reading");
            }
        } else if (rule != Rule.G05 && evidence.isEmpty()) {
            throw new IllegalArgumentException("a finding about an object needs evidence");
        }
        if (detail instanceof PersonalRoleWithoutPerson d) {
            List<Facts.Coverage> people = coverage.stream().filter(c -> c.source().equals(d.declaredPerson().source())).toList();
            if (people.isEmpty() || !people.stream().allMatch(Facts.Coverage::clean)) {
                throw new IllegalArgumentException("nobody left if the HR data were not read completely");
            }
        }
    }
}
