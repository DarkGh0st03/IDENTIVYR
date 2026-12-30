package io.identivyr.access.postgresql;

import io.identivyr.access.EntityRef;
import io.identivyr.access.postgresql.PostgresqlFacts.Item;
import io.identivyr.observation.projection.Projection.Applicability;
import io.identivyr.observation.projection.Projection.LatestObservation;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

/**
 * The password-credential metadata of one PostgreSQL cluster (FR-005, FR-066, FR-067), for the {@code credentials-report}
 * command. Only metadata: it reads a role's {@code valid_until} (the password's expiry) and {@code can_login}, never a
 * password, a hash or a verifier ({@code rolpassword} needs superuser and the connector does not read it). Add-only:
 * nothing else under this package changes, and it judges nothing new.
 *
 * <p>A role's row never proves that a password exists: {@code valid_until} null means "if there is a password it does not
 * expire", and a role can sign in with a certificate or have no password. So existence and persistence are {@code
 * not-observed}; the expiry is a read fact with its own closed set of values (see {@link #expiry}).
 */
public final class CredentialsPostgresql {

    /**
     * One password credential of a role (one row).
     *
     * @param passwordExpiry one of the closed set: expires:&lt;ISO&gt;, expired:&lt;ISO&gt;, expired-no-date, no-expiry
     *     (valid_until infinity), no-expiry-set (valid_until null — read, not observed-missing), not-observed
     * @param canLogin whether the role can sign in; {@code null} if not read
     * @param predefined whether the role is a predefined PostgreSQL role (a password is unlikely)
     */
    public record Credential(EntityRef subject, String subjectName, String passwordExpiry, Boolean canLogin, boolean predefined,
            Applicability applicability, LatestObservation observation) {
    }

    /** A credential that could be there but was not shown: not a row and not vanished. */
    public record Missing(EntityRef subject, String reason, String detail) {
    }

    public record Report(List<Credential> credentials, List<Missing> missing) {
    }

    /**
     * Every role that was observed, as one password-credential row each, plus what was referenced but not read.
     *
     * @param asOf the evaluation time, so "expired" and "expires" are told apart deterministically, not by the wall clock
     */
    public Report of(PostgresqlFacts facts, Instant asOf) {
        List<Credential> credentials = new ArrayList<>();
        List<Missing> missing = new ArrayList<>();
        for (String oid : new TreeSet<>(facts.roles())) {
            EntityRef subject = new EntityRef(facts.source(), PostgresqlFacts.ROLE, oid);
            Item role = facts.item(PostgresqlFacts.ROLE, oid);
            if (role == null || !role.item().usable()) {
                // Referenced by something observed but its own state was not read: unknown, not absent.
                missing.add(new Missing(subject, "pg-role-not-read", "the role " + oid + " was referenced but its own state was not read"));
                continue;
            }
            credentials.add(new Credential(subject, role.facts().get("name"), expiry(role.facts().get("valid_until"), asOf),
                    PostgresqlFacts.bool(role.facts().get("can_login")), ServerVersion.isPredefined(oid), role.item().applicability(),
                    role.item().observation()));
        }
        return new Report(credentials, missing);
    }

    /** The closed set of expiry values from {@code rolvaliduntil}, with no judgment (R4/R5 of the form). */
    static String expiry(String validUntil, Instant asOf) {
        if (validUntil == null) {
            return "no-expiry-set"; // read: if there is a password it does not expire — not the same as not-observed
        }
        if (validUntil.equals("infinity")) {
            return "no-expiry";
        }
        if (validUntil.equals("-infinity")) {
            return "expired-no-date";
        }
        Instant when;
        try {
            when = Instant.parse(validUntil);
        } catch (RuntimeException e) {
            return "not-observed"; // a value we cannot read as a time is not a claim of expiry
        }
        return when.isAfter(asOf) ? "expires:" + validUntil : "expired:" + validUntil;
    }
}
