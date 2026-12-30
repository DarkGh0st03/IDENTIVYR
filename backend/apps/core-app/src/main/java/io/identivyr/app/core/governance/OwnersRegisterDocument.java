package io.identivyr.app.core.governance;

import io.identivyr.app.core.command.ReportNames;
import io.identivyr.app.core.governance.GovernanceReader.Owners;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/** The saved register of owners as the API gives it (UIR-003): what {@code owners-report} writes, with the names of an API. */
public final class OwnersRegisterDocument {

    /** What the command says of its list, and what is different here. */
    public static final List<String> LIMITS = Stream.concat(OwnersReport.LIMITS.stream(), Stream.of(
            "it is what one evaluation saw, which the register names: a change of the declarations is here only after the next one",
            "a declaration that no identity has is only counted: owners-report names it",
            "each reading of this list is in the audit record")).toList();

    private static final ReportNames NAMES = new ReportNames(Map.of("not_evaluable", "notEvaluable", "run_not_published_yet", "runNotPublishedYet",
            "sources_not_declared", "sourcesNotDeclared", "connector_type", "connectorType", "without_identity", "declarationsWithoutIdentity",
            "accepted_until", "acceptedUntil", "declared_owner", "declaredOwner", "declared_person", "declaredPerson", "last_observed", "lastObserved"));

    private OwnersRegisterDocument() {
    }

    /**
     * @param latest the last evaluation recorded, whatever build did it
     * @param changed the sources that changed after the evaluation of the register
     */
    public static Map<String, Object> register(Owners owners, long latest, Collection<String> changed) {
        List<String> standing = new ArrayList<>();
        if (owners.evaluation().sequence() != latest) {
            standing.add("not-of-the-last-evaluation");
        }
        if (!changed.isEmpty()) {
            standing.add("sources-changed-since");
        }
        if (owners.attempt().isPresent()) {
            standing.add("later-attempt-not-recorded");
        } else if (!owners.attemptsKnown()) {
            standing.add("later-attempts-not-known");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluation", owners.evaluation().sequence());
        out.put("evaluatedAt", owners.evaluation().header().get("evaluatedAt"));
        out.put("declarations", owners.evaluation().header().get("declarations"));
        // Never empty: whoever shows an owner has to say of when it is.
        out.put("standing", standing.isEmpty() ? List.of("current") : standing);
        out.put("sourcesChangedSince", changed);
        out.put("laterAttempt", owners.attempt().orElse(null));
        out.putAll(NAMES.named(owners.sources()));
        return out;
    }

    public static List<Map<String, Object>> identities(Owners owners) {
        return owners.entries().stream().map(NAMES::named).toList();
    }
}
