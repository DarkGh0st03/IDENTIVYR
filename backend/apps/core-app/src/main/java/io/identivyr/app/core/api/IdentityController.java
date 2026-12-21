package io.identivyr.app.core.api;

import io.identivyr.app.core.audit.AdminAuditRecorder;
import io.identivyr.app.core.identity.IdentityDocuments;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.evidence.Payload;
import io.identivyr.evidence.Target;
import io.identivyr.identity.EvaluationRefusedException;
import io.identivyr.identity.IdentityId;
import io.identivyr.identity.PrincipalRef;
import io.identivyr.identity.Results.ClaimantGroup;
import io.identivyr.identity.Results.CorrelationResult;
import io.identivyr.identity.Results.IdentityResult;
import io.identivyr.identity.Results.PrincipalResult;
import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The read-only identity view for platform administrators (M1.4c, ADR-043 §10). Every endpoint is a GET,
 * needs the {@code platform-admin} role, evaluates the identity derivation once in one read-only projection
 * snapshot, and records {@code admin.identity.read} in the evidence ledger before answering (fail closed).
 * Nothing is written except that audit event. Refusals: {@code 422} when a bound or the listing limit would
 * be exceeded (the event names the bound), {@code 429} when the evaluation capacity is in use, {@code 503}
 * when the projection cannot be read or the identity configuration does not match the projected sources.
 *
 * <p>Every response is sized before it is built: its entries (nested lists included, as
 * {@link CorrelationResult#entries()} counts them) must not exceed {@code max-listing-entries}, or the view is
 * refused as a whole ({@code 422}, {@code bound:max-listing-entries}), never truncated. Lookups are by hash,
 * linear in the result. Serialization happens after the evaluation and is not under its time bound; it is
 * bounded by the listing limit.
 */
@RestController
public class IdentityController {

    public static final String SUMMARY_PATH = "/api/v1/admin/identity/summary";
    public static final String INVENTORY_PATH = "/api/v1/admin/identity/inventory";
    public static final String PRINCIPAL_PATH = "/api/v1/admin/identity/principal";
    public static final String IDENTITY_PATH = "/api/v1/admin/identity/identity";

    static final String EVENT_TYPE = "admin.identity.read";
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9-]{0,62}");
    private static final Pattern TYPE = Pattern.compile("[a-z0-9][a-z0-9.-]{0,62}");
    private static final int MAX_NATIVE_ID = 512;

    private final IdentityService identity;
    private final AdminAuditRecorder audit;

    public IdentityController(IdentityService identity, AdminAuditRecorder audit) {
        this.identity = identity;
        this.audit = audit;
    }

    /** Context, authoritative source, sources, and counts per outcome and currency. */
    @GetMapping(SUMMARY_PATH)
    public ResponseEntity<Map<String, Object>> summary(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        Target target = new Target("identity", "summary");
        Optional<CorrelationResult> r = evaluate(token, target, "summary", request);
        if (r.isEmpty()) {
            return refused();
        }
        Map<String, Object> body = IdentityDocuments.header(r.get());
        body.put("summary", IdentityDocuments.summary(r.get()));
        success(token, target, "summary", r.get(), 1, request);
        return ResponseEntity.ok(body);
    }

    /** The complete bounded inventory: every identity, principal and reference of one evaluation. */
    @GetMapping(INVENTORY_PATH)
    public ResponseEntity<Map<String, Object>> inventory(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        Target target = new Target("identity", "inventory");
        Optional<CorrelationResult> r = evaluate(token, target, "inventory", request);
        if (r.isEmpty()) {
            return refused();
        }
        int entries = r.get().entries();
        if (tooLarge(token, target, "inventory", entries, request)) {
            return refused();
        }
        Map<String, Object> body = IdentityDocuments.full(r.get());
        success(token, target, "inventory", r.get(), entries, request);
        return ResponseEntity.ok(body);
    }

    /** One principal or reference. */
    @GetMapping(PRINCIPAL_PATH)
    public ResponseEntity<Map<String, Object>> principal(@RequestParam(required = false) String source,
            @RequestParam(required = false) String type, @RequestParam(required = false) String nativeId,
            @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        if (source == null || !SOURCE.matcher(source).matches() || type == null || !TYPE.matcher(type).matches()
                || nativeId == null || nativeId.isEmpty() || nativeId.length() > MAX_NATIVE_ID) {
            throw new InvalidRequestException("source, type and nativeId are required and well-formed");
        }
        PrincipalRef ref = new PrincipalRef(source, type, nativeId);
        Target target = new Target("source_system", source);
        Optional<CorrelationResult> r = evaluate(token, target, "principal", request);
        if (r.isEmpty()) {
            return refused();
        }
        Optional<PrincipalResult> p = Stream.concat(r.get().principals().stream(), r.get().references().stream())
                .filter(x -> x.ref().equals(ref)).findFirst();
        if (p.isEmpty()) {
            audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", "principal")
                    .put("result", "unknown-principal").build(), request);
            return ResponseEntity.notFound().build();
        }
        List<ClaimantGroup> groups = groups(r.get(), List.of(p.get()));
        int entries = p.get().entries() + groupEntries(groups);
        if (tooLarge(token, target, "principal", entries, request)) {
            return refused();
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("context", IdentityDocuments.context(r.get().context()));
        body.put("principal", IdentityDocuments.principal(p.get()));
        body.put("claimantGroups", groups.stream().map(IdentityDocuments::claimantGroup).toList());
        success(token, target, "principal", r.get(), entries, request);
        return ResponseEntity.ok(body);
    }

    /** One identity, its associations, and the results of its associated principals. */
    @GetMapping(IDENTITY_PATH)
    public ResponseEntity<Map<String, Object>> identity(@RequestParam(required = false) String id,
            @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        if (!IdentityId.isWellFormed(id)) {
            throw new InvalidRequestException("id must be a well-formed identity identifier");
        }
        Target target = new Target("identity", id);
        Optional<CorrelationResult> r = evaluate(token, target, "identity", request);
        if (r.isEmpty()) {
            return refused();
        }
        Optional<IdentityResult> i = r.get().identities().stream().filter(x -> x.identityId().equals(id)).findFirst();
        if (i.isEmpty()) {
            audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", "identity")
                    .put("result", "unknown-identity").build(), request);
            return ResponseEntity.notFound().build();
        }
        // A hash set of the associated principals: one pass over the principals, never a list lookup per principal.
        Set<PrincipalRef> refs = new HashSet<>();
        i.get().associations().forEach(a -> refs.add(a.principal()));
        List<PrincipalResult> associated = new ArrayList<>();
        for (PrincipalResult p : r.get().principals()) {
            if (refs.contains(p.ref())) {
                associated.add(p);
            }
        }
        List<ClaimantGroup> groups = groups(r.get(), associated);
        long entries = i.get().entries() + groupEntries(groups);
        for (PrincipalResult p : associated) {
            entries += p.entries();
        }
        if (tooLarge(token, target, "identity", entries, request)) {
            return refused();
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("context", IdentityDocuments.context(r.get().context()));
        body.put("identity", IdentityDocuments.identity(i.get()));
        body.put("principals", associated.stream().map(IdentityDocuments::principal).toList());
        body.put("claimantGroups", groups.stream().map(IdentityDocuments::claimantGroup).toList());
        success(token, target, "identity", r.get(), (int) entries, request);
        return ResponseEntity.ok(body);
    }

    /** The claimant groups the principals' associations name, once each, in key order. */
    private static List<ClaimantGroup> groups(CorrelationResult r, List<PrincipalResult> principals) {
        Set<String> keys = new TreeSet<>();
        principals.forEach(p -> keys.addAll(p.association().claimantGroups()));
        if (keys.isEmpty()) {
            return List.of();
        }
        Map<String, ClaimantGroup> byKey = new HashMap<>();
        r.claimantGroups().forEach(g -> byKey.put(g.key(), g));
        List<ClaimantGroup> out = new ArrayList<>();
        keys.forEach(k -> out.add(byKey.get(k)));
        return out;
    }

    private static int groupEntries(List<ClaimantGroup> groups) {
        int n = 0;
        for (ClaimantGroup g : groups) {
            n += 1 + g.claimants().size();
        }
        return n;
    }

    /** Records the refusal of a view larger than the listing limit; true when refused. */
    private boolean tooLarge(Jwt token, Target target, String view, long entries, HttpServletRequest request) {
        int limit = identity.properties().api().maxListingEntries();
        if (entries <= limit) {
            return false;
        }
        audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", view)
                .put("result", "refused").put("refusal", "bound:max-listing-entries").put("entries", entries)
                .build(), request);
        return true;
    }

    /** Evaluates, or records the refusal and returns empty (the caller answers {@code 422}). */
    private Optional<CorrelationResult> evaluate(Jwt token, Target target, String view, HttpServletRequest request) {
        try {
            return Optional.of(identity.evaluate());
        } catch (EvaluationRefusedException e) {
            audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", view).put("result", "refused")
                    .put("refusal", e.code()).build(), request);
            if (!e.boundExceeded()) {
                throw new IdentityConfigurationMismatchException(e.code());
            }
            return Optional.empty();
        } catch (IdentityService.CapacityExhaustedException e) {
            audit.recordFailure(token, EVENT_TYPE, target, Payload.builder().put("view", view).put("result", "busy")
                    .build(), request);
            throw e;
        }
    }

    private void success(Jwt token, Target target, String view, CorrelationResult r, int returned,
            HttpServletRequest request) {
        audit.recordSuccess(token, EVENT_TYPE, target, Payload.builder()
                .put("view", view)
                .put("returned", returned)
                .put("evaluatedAt", r.context().evaluatedAt().toString())
                .put("evaluationContextDigest", r.context().evaluationContextDigest())
                .put("contentDigest", r.contentDigest())
                .build(), request);
    }

    private static ResponseEntity<Map<String, Object>> refused() {
        return ResponseEntity.status(HttpStatus.UNPROCESSABLE_CONTENT).build();
    }

    /** The identity configuration does not match the projected sources: nothing is concluded ({@code 503}). */
    static final class IdentityConfigurationMismatchException extends RuntimeException {

        IdentityConfigurationMismatchException(String code) {
            super("identity evaluation refused: " + code);
        }
    }
}
