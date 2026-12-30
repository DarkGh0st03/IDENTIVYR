package io.identivyr.access.directory;

import io.identivyr.access.EntityRef;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.LatestObservation;
import io.identivyr.observation.projection.Projection.ObjectState;
import io.identivyr.observation.projection.Projection.SourceState;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The password-credential metadata of one Active Directory source (FR-005, FR-066, FR-067, FR-069, FR-033), for the
 * {@code credentials-report} command. Only metadata: it reads <em>when</em> a credential changed or expires, never a
 * value, a hash or a key. The dates come from the connector's {@code collect-account-dates} facts
 * ({@code sign_in_key_changed_at}, {@code sign_in_key_expires_at}, {@code account_expires_at}, {@code last_sign_in_at});
 * a date is an ISO instant that this reader tells apart from "expired" against the evaluation time, a special value is a
 * closed token kept as the connector set it.
 *
 * <p>Add-only: it reads the account {@link ObjectState}s directly and judges nothing new. A new fact that was not read is
 * absent, never {@code false}: an absent date reads as {@code not-observed}, not as "no expiry" (the connector carries
 * readability the {@code has_service_principal_name} way). When no account of the source carries any date fact, the whole
 * source predates the setting or it is off, and that is said once in {@code missing} as {@code ad-dates-not-collected}.
 */
public final class CredentialsDirectory {

    static final String USER = "ad.user";
    static final String COMPUTER = "ad.computer";
    private static final Set<Applicability> USABLE = Set.of(Applicability.CONTEMPORARY, Applicability.UNCERTAIN);
    private static final long SMARTCARD_REQUIRED = 0x40000L;

    /**
     * One password credential of one account (one row).
     *
     * @param persistent {@code yes} (the computed expiry is no-expiry), {@code no}, {@code rotation-delegated} (a computer
     *     or a managed service account rotates its own password), or {@code not-observed}
     * @param lastSignIn the last sign-in of a computer or managed service account; {@code null} for a user (never read)
     */
    public record Credential(EntityRef subject, String subjectName, String changedAt, String passwordExpiry, String accountExpiry,
            String persistent, String existence, Boolean accountDisabled, boolean smartCardRequired, String lastSignIn,
            Applicability applicability, LatestObservation observation) {
    }

    public record Missing(EntityRef subject, String reason, String detail) {
    }

    public record Report(List<Credential> credentials, List<Missing> missing) {
    }

    /** One password-credential row per observed account; a source that collected no dates is named once in missing. */
    public Report of(SourceState source, Collection<ObjectState> objects, Instant asOf) {
        List<Credential> credentials = new ArrayList<>();
        List<Missing> missing = new ArrayList<>();
        boolean anyAccount = false;
        boolean anyDateFact = false;
        List<ObjectState> accounts = objects.stream()
                .filter(o -> USER.equals(o.type()) || COMPUTER.equals(o.type()))
                .filter(o -> o.applicability() != Applicability.NOT_OBSERVED_IN_COMPLETE_RUN)
                .sorted(Comparator.comparing(ObjectState::type).thenComparing(ObjectState::nativeId))
                .toList();
        for (ObjectState o : accounts) {
            anyAccount = true;
            EntityRef subject = new EntityRef(source.source(), o.type(), o.nativeId());
            boolean usable = USABLE.contains(o.applicability()) && o.latestObservation() != null;
            Map<String, String> facts = o.applicableVersion() == null ? Map.of() : o.applicableVersion().facts();
            if (facts.containsKey("sign_in_key_changed_at") || facts.containsKey("sign_in_key_expires_at")
                    || facts.containsKey("account_expires_at") || facts.containsKey("last_sign_in_at")) {
                anyDateFact = true;
            }
            if (!usable || facts.get("sam_account_name") == null) {
                missing.add(new Missing(subject, "ad-account-not-read",
                        "the account " + o.nativeId() + " was referenced but its own facts were not read"));
                continue;
            }
            boolean computer = COMPUTER.equals(o.type());
            boolean managed = "true".equals(facts.get("managed_service_account"));
            String changedAt = changed(facts.get("sign_in_key_changed_at"));
            String passwordExpiry = expiry(facts.get("sign_in_key_expires_at"), asOf);
            String accountExpiry = expiry(facts.get("account_expires_at"), asOf);
            credentials.add(new Credential(subject, facts.get("sam_account_name"), changedAt, passwordExpiry, accountExpiry,
                    persistent(computer, managed, facts.get("sign_in_key_expires_at")), existence(facts.get("sign_in_key_changed_at")),
                    bool(facts.get("account_disabled")), smartCard(facts.get("user_account_control")),
                    computer ? lastSignIn(facts.get("last_sign_in_at")) : null, o.applicability(), o.latestObservation()));
        }
        if (anyAccount && !anyDateFact) {
            // The source was read, but no account carries a date: the connector's collect-account-dates setting is off,
            // or the run predates the 0.4.0 connector. Said once, not once per account; and no row is produced.
            missing.add(new Missing(null, "ad-dates-not-collected",
                    "no date was read for this Active Directory source: the connector setting is off, the run is older than connector 0.4.0, "
                            + "or the identity has no right to read the dates; no credential row is produced"));
            return new Report(List.of(), missing);
        }
        return new Report(credentials, missing);
    }

    /** The closed expiry set (same as the guide and the PostgreSQL reader), comparing an ISO date to the evaluation time. */
    static String expiry(String fact, Instant asOf) {
        if (fact == null) {
            return "not-observed"; // not read (absent fact): never "no expiry"
        }
        if (fact.equals("no-expiry") || fact.equals("change-at-next-sign-in") || fact.equals("not-observed") || fact.equals("not-set")) {
            return fact;
        }
        try {
            Instant when = Instant.parse(fact);
            return when.isAfter(asOf) ? "expires:" + fact : "expired:" + fact;
        } catch (RuntimeException e) {
            return "not-observed";
        }
    }

    static String changed(String fact) {
        if (fact == null) {
            return "not-observed";
        }
        if (fact.equals("change-at-next-sign-in") || fact.equals("not-set")) {
            return fact; // not-set: the attribute is readable and absent (the password was never set)
        }
        try {
            Instant.parse(fact);
            return fact;
        } catch (RuntimeException e) {
            return "not-observed";
        }
    }

    /** FR-069: a user is persistent only when the computed password expiry is no-expiry; a machine rotates its own. */
    static String persistent(boolean computer, boolean managed, String computedExpiry) {
        if (computer || managed) {
            return "rotation-delegated"; // the computer or the managed service account rotates its own password (R3/C6)
        }
        if (computedExpiry == null || computedExpiry.equals("not-observed") || computedExpiry.equals("not-set")) {
            return "not-observed"; // the server did not compute the expiry: persistence cannot be told
        }
        return computedExpiry.equals("no-expiry") ? "yes" : "no";
    }

    /** A password set at a known time exists; "change at next sign-in" or an unread date leave it not-observed. */
    static String existence(String changedFact) {
        String changed = changed(changedFact);
        // not-set (no recorded change time) does not prove the password does not exist: Active Directory allows empty
        // passwords (PASSWD_NOTREQD), so it is not-observed, not "no".
        return changed.equals("not-observed") || changed.equals("change-at-next-sign-in") || changed.equals("not-set") ? "not-observed" : "yes";
    }

    private static String lastSignIn(String fact) {
        if (fact == null) {
            return "not-observed";
        }
        if (fact.equals("never") || fact.equals("not-observed")) {
            return fact;
        }
        try {
            Instant.parse(fact);
            return fact;
        } catch (RuntimeException e) {
            return "not-observed";
        }
    }

    private static boolean smartCard(String userAccountControl) {
        try {
            return userAccountControl != null && (Long.parseLong(userAccountControl) & SMARTCARD_REQUIRED) != 0;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static Boolean bool(String text) {
        return "true".equals(text) ? Boolean.TRUE : "false".equals(text) ? Boolean.FALSE : null;
    }
}
