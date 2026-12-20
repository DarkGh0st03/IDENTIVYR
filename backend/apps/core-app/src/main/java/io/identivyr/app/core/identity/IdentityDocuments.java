package io.identivyr.app.core.identity;

import io.identivyr.identity.IdentityReason;
import io.identivyr.identity.PrincipalRef;
import io.identivyr.identity.Results.Association;
import io.identivyr.identity.Results.BindingOccurrence;
import io.identivyr.identity.Results.Candidate;
import io.identivyr.identity.Results.ClaimantGroup;
import io.identivyr.identity.Results.Classification;
import io.identivyr.identity.Results.Context;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Results.Evidence;
import io.identivyr.identity.Results.IdentityAssociation;
import io.identivyr.identity.Results.IdentityResult;
import io.identivyr.identity.Results.PrincipalResult;
import io.identivyr.identity.Results.ReferenceDetail;
import io.identivyr.identity.Results.RuleBinding;
import io.identivyr.identity.Results.ServiceAccountLink;
import io.identivyr.identity.Results.SourceResult;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * JSON documents of identity results (ADR-043 §10): identifiers, evidence references and outcomes. No
 * display name, title, distinguished name, directory account name (sAMAccountName), user principal name or
 * e-mail address of a principal is included. The one exception is necessary reference information: a
 * Kubernetes binding subject is reported as the binding states it ({@code kind}, {@code name},
 * {@code namespace}, {@code apiGroup}), because that reference is what the binding grants to; it is not an
 * attribute of a resolved principal and never establishes one.
 */
public final class IdentityDocuments {

    private IdentityDocuments() {
    }

    public static Map<String, Object> context(Context c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("evaluatorVersion", c.evaluatorVersion());
        m.put("evaluatedAt", c.evaluatedAt().toString());
        m.put("projectionConfigurationDigest", c.projectionConfigurationDigest());
        m.put("epochs", c.epochs());
        m.put("identityConfigurationDigest", c.identityConfigurationDigest());
        m.put("authoritativeSource", c.authoritativeSource());
        m.put("laboratory", c.laboratory());
        m.put("enabledRules", c.enabledRules());
        List<Map<String, Object>> rules = new ArrayList<>();
        for (RuleBinding b : c.rules()) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("id", b.id());
            d.put("trusted", b.trusted());
            d.put("source", b.source());
            d.put("principalType", b.principalType());
            d.put("attributes", b.attributes());
            d.put("authoritativeSource", b.authoritativeSource());
            d.put("approval", b.approval());
            d.put("approvalScope", b.approvalScope());
            rules.add(d);
        }
        m.put("rules", rules);
        m.put("evaluationContextDigest", c.evaluationContextDigest());
        return m;
    }

    public static Map<String, Object> header(CorrelationResult r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("context", context(r.context()));
        m.put("contentDigest", r.contentDigest());
        m.put("semanticDigest", r.semanticDigest());
        Map<String, Object> auth = new LinkedHashMap<>();
        auth.put("configured", r.authoritativeSource().configured());
        auth.put("source", r.authoritativeSource().source());
        auth.put("health", name(r.authoritativeSource().health()));
        auth.put("identityConfidence", name(r.authoritativeSource().identityConfidence()));
        auth.put("incomplete", r.authoritativeSource().incomplete());
        m.put("authoritativeSource", auth);
        List<Map<String, Object>> sources = new ArrayList<>();
        for (SourceResult s : r.sources()) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("source", s.source());
            d.put("connectorType", s.connectorType());
            d.put("evaluated", s.evaluated());
            d.put("reason", s.reason());
            d.put("objectsScanned", s.objectsScanned());
            d.put("principals", s.principals());
            d.put("references", s.references());
            d.put("anchors", s.anchors());
            sources.add(d);
        }
        m.put("sources", sources);
        Map<String, Object> scan = new LinkedHashMap<>();
        scan.put("objectsScanned", r.scan().objectsScanned());
        scan.put("relationshipsScanned", r.scan().relationshipsScanned());
        scan.put("anchors", r.scan().anchors());
        scan.put("principals", r.scan().principals());
        scan.put("claims", r.scan().claims());
        m.put("scan", scan);
        m.put("limitations", List.of("usage-not-observed", "ownership-not-derived", "cross-source-evidence-not-simultaneous",
                "employee-number-reuse-not-detectable", "no-historical-reconstruction"));
        return m;
    }

    /** Counts per outcome × currency, per source and per native kind. */
    public static Map<String, Object> summary(CorrelationResult r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("identities", r.identities().size());
        m.put("principals", r.principals().size());
        m.put("references", r.references().size());
        m.put("claimantGroups", r.claimantGroups().size());
        Map<String, Map<String, Integer>> outcomes = new TreeMap<>();
        Map<String, Map<String, Integer>> bySource = new TreeMap<>();
        Map<String, Integer> kinds = new TreeMap<>();
        Map<String, Integer> operators = new TreeMap<>();
        int definitive = 0;
        for (List<PrincipalResult> list : List.of(r.principals(), r.references())) {
            for (PrincipalResult p : list) {
                Association a = p.association();
                outcomes.computeIfAbsent(a.outcome().name(), k -> new TreeMap<>()).merge(a.currency().name(), 1, Integer::sum);
                bySource.computeIfAbsent(p.ref().source(), k -> new TreeMap<>()).merge(a.outcome().name(), 1, Integer::sum);
                kinds.merge(p.classification().nativeKind().name(), 1, Integer::sum);
                operators.merge(p.classification().operator().name(), 1, Integer::sum);
                if (a.definitiveCurrent()) {
                    definitive++;
                }
            }
        }
        m.put("outcomeByCurrency", outcomes);
        m.put("outcomeBySource", bySource);
        m.put("nativeKinds", kinds);
        m.put("operatorIndications", operators);
        m.put("definitiveCurrentAssociations", definitive);
        m.put("ownershipUndetermined", r.principals().size() + r.references().size());
        Map<String, Integer> findings = new TreeMap<>();
        for (IdentityResult i : r.identities()) {
            i.findings().forEach(f -> findings.merge(f.code(), 1, Integer::sum));
        }
        m.put("identityFindings", findings);
        return m;
    }

    public static Map<String, Object> identity(IdentityResult i) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("identityId", i.identityId());
        m.put("anchor", ref(i.anchor()));
        m.put("anchorEvidence", evidence(i.anchorEvidence()));
        m.put("employment", i.employment());
        List<Map<String, Object>> as = new ArrayList<>();
        for (IdentityAssociation a : i.associations()) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("principal", ref(a.principal()));
            d.put("outcome", a.outcome().name());
            d.put("currency", a.currency().name());
            as.add(d);
        }
        m.put("associations", as);
        m.put("findings", codes(i.findings()));
        return m;
    }

    public static Map<String, Object> principal(PrincipalResult p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ref", ref(p.ref()));
        m.put("entityKind", p.entityKind().name());
        m.put("classification", classification(p.classification()));
        m.put("association", association(p.association()));
        Map<String, Object> ownership = new LinkedHashMap<>();
        ownership.put("state", p.ownership().name());
        ownership.put("reasons", codes(p.ownershipReasons()));
        m.put("ownership", ownership);
        m.put("evidence", evidence(p.evidence()));
        if (p.reference() != null) {
            m.put("reference", reference(p.reference()));
        }
        return m;
    }

    static Map<String, Object> classification(Classification c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("nativeKind", c.nativeKind().name());
        m.put("technicalClass", c.technicalClass().name());
        m.put("operator", c.operator().name());
        m.put("basis", c.basis().name());
        m.put("currency", c.currency().name());
        m.put("reasons", codes(c.reasons()));
        return m;
    }

    static Map<String, Object> association(Association a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("outcome", a.outcome().name());
        m.put("currency", a.currency().name());
        m.put("definitiveCurrent", a.definitiveCurrent());
        m.put("identityId", a.identityId());
        m.put("anchor", a.anchor() == null ? null : ref(a.anchor()));
        m.put("basis", a.basis());
        m.put("identifierValues", a.identifierValues());
        List<Map<String, Object>> cs = new ArrayList<>();
        for (Candidate c : a.candidates()) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("identityId", c.identityId());
            d.put("anchor", ref(c.anchor()));
            d.put("value", c.value());
            cs.add(d);
        }
        m.put("candidates", cs);
        m.put("unresolvedValues", a.unresolvedValues());
        m.put("claimantGroups", a.claimantGroups());
        m.put("reasons", codes(a.reasons()));
        m.put("qualifications", codes(a.qualifications()));
        m.put("anchorEvidence", a.anchorEvidence() == null ? null : evidence(a.anchorEvidence()));
        return m;
    }

    static Map<String, Object> reference(ReferenceDetail r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", r.kind());
        m.put("name", r.name());
        m.put("namespace", r.namespace());
        m.put("apiGroup", r.apiGroup());
        List<Map<String, Object>> bs = new ArrayList<>();
        for (BindingOccurrence b : r.bindings()) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("binding", ref(b.binding()));
            d.put("applicability", b.applicability().name());
            bs.add(d);
        }
        m.put("bindings", bs);
        List<Map<String, Object>> links = new ArrayList<>();
        for (ServiceAccountLink l : r.serviceAccounts()) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("serviceAccount", ref(l.serviceAccount()));
            d.put("state", l.state().name());
            d.put("applicability", l.applicability().name());
            d.put("endpointResolved", l.endpointResolved());
            d.put("endpointApplicability", name(l.endpointApplicability()));
            links.add(d);
        }
        m.put("serviceAccounts", links);
        return m;
    }

    /** A shared claimant group: every principal of one source claiming one identifier value, once. */
    public static Map<String, Object> claimantGroup(ClaimantGroup g) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("key", g.key());
        m.put("source", g.source());
        m.put("identityId", g.identityId());
        m.put("value", g.value());
        m.put("claimants", g.claimants().stream().map(IdentityDocuments::ref).toList());
        return m;
    }

    static Map<String, Object> evidence(Evidence e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("applicability", e.applicability().name());
        m.put("findings", e.findings());
        m.put("latestRun", e.latestRun() == null ? null : e.latestRun().toString());
        return m;
    }

    public static Map<String, Object> ref(PrincipalRef r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("source", r.source());
        m.put("type", r.type());
        m.put("nativeId", r.nativeId());
        return m;
    }

    static List<String> codes(Collection<IdentityReason> reasons) {
        return reasons.stream().map(IdentityReason::code).toList();
    }

    private static String name(Enum<?> e) {
        return e == null ? null : e.name();
    }

    /** The complete result: header, summary, identities, principals, references, claimant groups. */
    public static Map<String, Object> full(CorrelationResult r) {
        Map<String, Object> m = header(r);
        m.put("summary", summary(r));
        m.put("identities", r.identities().stream().map(IdentityDocuments::identity).toList());
        m.put("principals", r.principals().stream().map(IdentityDocuments::principal).toList());
        m.put("references", r.references().stream().map(IdentityDocuments::principal).toList());
        m.put("claimantGroups", r.claimantGroups().stream().map(IdentityDocuments::claimantGroup).toList());
        return m;
    }
}
