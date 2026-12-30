package io.identivyr.access.directory;

import io.identivyr.access.AccessResult;
import io.identivyr.access.AccessResult.Outcome;
import io.identivyr.access.EntityRef;
import io.identivyr.access.EvaluationProvenance;
import io.identivyr.access.EvaluationRefusedException;
import io.identivyr.access.Reason;
import io.identivyr.access.Work;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.EvaluationContext;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The members of the declared privileged Active Directory groups (FR-054), for the {@code privileged-report} command. It
 * reuses {@link DirectoryMembershipEvaluator} without judging anything new: for a confirmed membership it writes a line,
 * for one that is only potential or unknown it writes a {@code missing} entry, and a declared group that was not observed
 * as current is also {@code missing}. Add-only: nothing under this package changes.
 *
 * <p>Which groups are privileged, and which members a declaration admits, are not the directory's to know: the caller
 * passes them through {@link Declared}, so this reader depends on no governance code. A directory can hold memberships
 * that end by themselves, and the connector does not read whether one does, so each row's expiry is reported as "not
 * observed" and such a line may in fact be temporary (FR-055 is partial); the caller writes that.
 */
public final class DirectoryPrivileges {

    public static final String NAME = "active-directory-privileges";
    private static final java.util.Set<String> PRINCIPALS = java.util.Set.of("ad.user", "ad.computer", "ad.group");

    /** What only governance knows: whether a group is declared privileged, and which members it admits. */
    public interface Declared {
        /** The key of the declared privileged group with this {@code sam_account_name}, or empty if it is not declared. */
        Optional<String> match(String groupSamName);

        /** Whether the declaration admits this principal as a member of the declared group. */
        boolean admits(String declaredKey, EntityRef principal, String principalName);

        /** Every declared privileged group, by key: one not observed as current is reported missing. */
        Collection<String> all();
    }

    /**
     * One privileged member.
     *
     * @param certain whether the membership was decided definitively (not on evidence left uncertain)
     * @param admitted whether the declaration admits this member for the group
     * @param canEnter whether the account can still sign in, or {@code null} if that was not observed
     */
    public record Row(EntityRef subject, String subjectName, EntityRef group, String groupName, boolean certain, boolean admitted,
            Boolean canEnter, LatestObservation observation) {
    }

    /** A membership that could be there but was not shown, or a declared group not seen as current: not a line, not lost. */
    public record Missing(EntityRef about, String criterion, Reason reason) {
    }

    public record Report(List<Row> rows, List<Missing> missing) {
    }

    public Report of(Collection<ObjectState> objects, DirectoryFacts facts, SourceState source, EvaluationContext context, Declared declared,
            Work work) {
        List<Row> rows = new ArrayList<>();
        List<Missing> missing = new ArrayList<>();
        DirectoryMembershipEvaluator evaluator = DirectoryMembershipEvaluator.of(source);
        EvaluationProvenance provenance = DirectoryMembershipEvaluator.provenance(context, source.source());
        // The name and sign-in state come from the observed objects; the members come from the facts, which include a member a
        // group's list names even where its own object was not observed (R7, an unseen member). Principals are taken in a fixed
        // order (type then id) so two reports on the same data are byte for byte equal (C5/R11).
        Map<String, ObjectState> observed = new LinkedHashMap<>();
        objects.stream().filter(o -> PRINCIPALS.contains(o.type()) && observed(o)).forEach(o -> observed.put(o.nativeId(), o));
        List<EntityRef> principals = facts.principals().stream()
                .sorted(Comparator.comparing(EntityRef::type).thenComparing(EntityRef::nativeId)).toList();
        Map<String, Boolean> seen = new LinkedHashMap<>();
        declared.all().forEach(k -> seen.put(k, false));
        try {
            for (ObjectState g : observed.values()) {
                if (!g.type().equals("ad.group")) {
                    continue;
                }
                String groupName = name(g);
                if (groupName == null) {
                    continue; // A group without a sam_account_name matches no declared name; it never crashes the report (R7).
                }
                Optional<String> key = declared.match(groupName);
                if (key.isEmpty()) {
                    continue;
                }
                seen.put(key.get(), true);
                EntityRef group = ref(g);
                int undecided = 0; // accounts the evaluator could not decide under the coverage: summarised, not one line each (C2)
                for (EntityRef p : principals) {
                    if (p.equals(group)) {
                        continue; // A group is not reported as a member of itself (R7).
                    }
                    work.step();
                    AccessResult r = evaluator.evaluate(DirectoryMembershipEvaluator.query(p, group), facts, provenance, work);
                    ObjectState po = observed.get(p.nativeId());
                    if (r.outcome() == Outcome.CONFIRMED) {
                        String memberName = po == null ? null : name(po);
                        // Only a member known by name can be matched against the declaration's admitted list; an unseen one cannot.
                        boolean admitted = memberName != null && declared.admits(key.get(), p, memberName);
                        rows.add(new Row(p, memberName, group, groupName, r.definitive(), admitted, po == null ? null : canEnter(po),
                                po == null ? null : po.latestObservation()));
                    } else if (r.outcome() == Outcome.POTENTIAL || namedButUncertain(r)) {
                        // Named by a membership the evaluator cannot settle (an unseen member, or an uncertain edge): kept by name.
                        missing.add(new Missing(p, "ad-member", new Reason("membership-uncertain", "membership of " + groupName + " not shown")));
                    } else if (r.outcome() == Outcome.UNKNOWN) {
                        undecided++; // an account the partial coverage leaves open, named by no membership: counted, not listed (C2)
                    }
                }
                if (undecided > 0) {
                    missing.add(new Missing(group, "ad-member",
                            new Reason("members-undecided", undecided + " account(s) of " + groupName + " could not be decided from the coverage that was read")));
                }
            }
        } catch (EvaluationRefusedException | Work.ExhaustedException e) {
            // A group too large to walk within the budget refuses the whole report, rather than a partial member list (C1/C3).
            rows.clear();
            missing.clear();
            missing.add(new Missing(new EntityRef(source.source(), "ad.group", "domain"), "ad-refused",
                    Reason.of(e instanceof EvaluationRefusedException r ? r.bound() : "work-limit-reached")));
            return new Report(List.of(), List.copyOf(missing));
        }
        seen.forEach((k, found) -> {
            if (!found) {
                // A group declared privileged for THIS source but not observed as current here; a group of another directory is
                // not looked for here, so it is never falsely called not-current (R7).
                missing.add(new Missing(new EntityRef(source.source(), "ad.group", k), "ad-member",
                        new Reason("privileged-group-not-current", "a declared privileged group was not observed as current")));
            }
        });
        return new Report(List.copyOf(rows), List.copyOf(missing));
    }

    private static boolean observed(ObjectState o) {
        return o.applicability() == Applicability.CONTEMPORARY || o.applicability() == Applicability.UNCERTAIN;
    }

    /**
     * Whether an UNKNOWN answer rests on a specific uncertain membership premise (the principal is named by a membership
     * whose state is not known), as opposed to merely incomplete coverage. The former is kept by name, the latter is counted (C2).
     */
    private static boolean namedButUncertain(AccessResult r) {
        // A reason whose detail names a specific membership edge (it carries the edge's "from>to" form, so it contains '>')
        // belongs to an account named by a membership: kept by name whatever its code (premise-unknown, a superseded or
        // contradicted reading). Only reasons that speak of the whole coverage (no edge, no '>') go to the per-group count.
        return r.outcome() == Outcome.UNKNOWN
                && r.reasons().stream().anyMatch(x -> x.code().equals("premise-unknown") || x.detail().contains(">"));
    }

    private static Map<String, String> facts(ObjectState o) {
        return o.applicableVersion() == null ? Map.of() : o.applicableVersion().facts();
    }

    private static String name(ObjectState o) {
        return facts(o).get("sam_account_name");
    }

    private static Boolean canEnter(ObjectState p) {
        String disabled = facts(p).get("account_disabled");
        return disabled == null ? null : !"true".equals(disabled);
    }

    private static EntityRef ref(ObjectState o) {
        return new EntityRef(o.source(), o.type(), o.nativeId());
    }
}
