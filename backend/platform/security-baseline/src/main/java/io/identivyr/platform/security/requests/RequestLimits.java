package io.identivyr.platform.security.requests;

import io.identivyr.platform.security.requests.Claim.Kind;
import io.identivyr.platform.security.requests.Refusals.Reason;
import io.identivyr.platform.security.requests.RequestLimitsConfiguration.Connections;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * How often, and how many at the same time (SR-033, ADR-064). Whoever has not signed in counts by address; whoever has, by
 * person, so that nobody can use up what others need. Stopping something is outside every count.
 *
 * <p>Before Spring Security, so that a request refused here costs nothing else and leaves nothing in the ledger. The ports
 * of the services are not its concern: they have TLS and limits of their own.
 */
public final class RequestLimits extends OncePerRequestFilter {

    /** How long the second stop of a person waits for the first: longer than a statement of the database can take. */
    private static final long STOP_WAIT_SECONDS = 35;

    private final RequestRules rules;
    private final ClientAddress addresses;
    private final Refusals refusals;
    private final Connections connections;
    private final Allowances strangers;
    private final Allowances probes;
    private final Allowances people;
    private final Allowances notAllowed;
    /** Fewer than the threads of the server, so that some are always left for the people who have signed in. */
    private final Semaphore strangersAtOnce;
    private final Semaphore filesAtOnce;
    private final Semaphore probesAtOnce;
    private final Semaphore returnsAtOnce;
    private final int personAtOnce;
    /**
     * All the rest together. Outside of it are what stops something, one request of each person and the sign-ins that end:
     * however many others ask, somebody can still sign in, open the page and halt or revoke.
     */
    private final Semaphore shared;
    private final Map<String, Running> running = new ConcurrentHashMap<>();
    private final Map<String, Running> stops = new ConcurrentHashMap<>();

    /** The requests of one person that are being answered. In the table only while there are some. */
    private static final class Running {
        final Semaphore turn = new Semaphore(1, true);
        int number;
    }

    RequestLimits(RequestRules rules, RequestLimitProperties p, ClientAddress addresses, Refusals refusals, Connections connections,
            int threads, LongSupplier nanos) {
        this.rules = rules;
        this.addresses = addresses;
        this.refusals = refusals;
        this.connections = connections;
        this.strangers = p.stranger().allowances(nanos);
        this.probes = p.probe().allowances(nanos);
        this.people = p.person().allowances(nanos);
        this.notAllowed = p.notAllowed().allowances(nanos);
        int probesAtOnce = Math.max(1, p.strangersAtOnce() / 5);
        int most = threads - Math.max(2, threads / 10);
        if (2 * p.strangersAtOnce() + probesAtOnce + p.returnsAtOnce() + p.personAtOnce() > most) {
            throw new IllegalArgumentException("identivyr.requests.limits: strangers-at-once, returns-at-once and person-at-once are too many for "
                    + threads + " threads (server.tomcat.threads.max)");
        }
        this.shared = new Semaphore(most - p.returnsAtOnce());
        this.strangersAtOnce = new Semaphore(p.strangersAtOnce());
        this.filesAtOnce = new Semaphore(p.strangersAtOnce());
        this.probesAtOnce = new Semaphore(probesAtOnce);
        this.returnsAtOnce = new Semaphore(p.returnsAtOnce());
        this.personAtOnce = p.personAtOnce();
    }

    /**
     * Whether one more refusal of this person may be written in the ledger. If not, it has been counted here and the answer
     * is {@link #refuse}.
     */
    public boolean mayBeRefused(String person, HttpServletRequest request, HttpServletResponse response) throws IOException {
        long wait = notAllowed.take(person);
        if (wait > 0) {
            refuse(request, response, new Claim(Kind.PERSON, person), Reason.NOT_ALLOWED, wait);
        }
        return wait == 0;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return request.isSecure();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
        Claim claim = rules.claim(request);
        if (claim.who() != null) {
            connections.signedIn(request);
        }
        switch (claim.kind()) {
            case OPEN -> chain.doFilter(request, response);
            case FILE -> atOnce(filesAtOnce, Reason.AT_ONCE, request, response, chain, claim);
            case PROBE -> {
                if (counted(probes, addresses.of(request), Reason.PROBE, request, response, claim)) {
                    atOnce(probesAtOnce, Reason.PROBE, request, response, chain, claim);
                }
            }
            case STRANGER, UNVERIFIABLE -> stranger(request, response, chain, claim);
            case PERSON -> person(request, response, chain, claim);
            case STOP -> stop(request, response, chain, claim);
            case RETURN -> {
                if (!returnsAtOnce.tryAcquire()) {
                    refuse(request, response, claim, Reason.SIGN_IN, 1);
                    return;
                }
                try {
                    chain.doFilter(request, response);
                } finally {
                    returnsAtOnce.release();
                }
            }
        }
    }

    private void stranger(HttpServletRequest request, HttpServletResponse response, FilterChain chain, Claim claim) throws ServletException, IOException {
        if (counted(strangers, addresses.of(request), Reason.ADDRESS, request, response, claim)
                && !(hasBody(request) && rules.refusedWithBody(request, response))) {
            atOnce(strangersAtOnce, Reason.AT_ONCE, request, response, chain, claim);
        }
    }

    private void atOnce(Semaphore places, Reason reason, HttpServletRequest request, HttpServletResponse response, FilterChain chain, Claim claim)
            throws ServletException, IOException {
        if (!places.tryAcquire()) {
            refuse(request, response, claim, reason, 1);
            return;
        }
        try {
            shared(request, response, chain, claim);
        } finally {
            places.release();
        }
    }

    private void shared(HttpServletRequest request, HttpServletResponse response, FilterChain chain, Claim claim)
            throws ServletException, IOException {
        if (!shared.tryAcquire()) {
            refuse(request, response, claim, Reason.AT_ONCE, 1);
            return;
        }
        try {
            chain.doFilter(request, response);
        } finally {
            shared.release();
        }
    }

    private void person(HttpServletRequest request, HttpServletResponse response, FilterChain chain, Claim claim) throws ServletException, IOException {
        if (!counted(people, claim.who(), Reason.PERSON, request, response, claim)) {
            return;
        }
        Running mine = enter(running, claim.who(), personAtOnce);
        if (mine == null) {
            refuse(request, response, claim, Reason.AT_ONCE, 1);
            return;
        }
        boolean only = mine.turn.tryAcquire();
        try {
            if (only) {
                chain.doFilter(request, response);
            } else {
                shared(request, response, chain, claim);
            }
        } finally {
            if (only) {
                mine.turn.release();
            }
            leave(running, claim.who());
        }
    }

    /** One runs, one waits, and a third is told that nothing was stopped. Nobody else's are touched. */
    private void stop(HttpServletRequest request, HttpServletResponse response, FilterChain chain, Claim claim) throws ServletException, IOException {
        Running mine = enter(stops, claim.who(), 2);
        if (mine == null) {
            refuse(request, response, claim, Reason.STOP, 1);
            return;
        }
        try {
            if (!mine.turn.tryAcquire(STOP_WAIT_SECONDS, TimeUnit.SECONDS)) {
                refuse(request, response, claim, Reason.STOP, 1);
                return;
            }
            try {
                chain.doFilter(request, response);
            } finally {
                mine.turn.release();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            refuse(request, response, claim, Reason.STOP, 1);
        } finally {
            leave(stops, claim.who());
        }
    }

    /** Null if there are already so many. */
    private static Running enter(Map<String, Running> table, String who, int most) {
        boolean[] entered = new boolean[1];
        Running mine = table.compute(who, (k, r) -> {
            Running found = r == null ? new Running() : r;
            if (found.number < most) {
                found.number++;
                entered[0] = true;
            }
            return found;
        });
        return entered[0] ? mine : null;
    }

    private static void leave(Map<String, Running> table, String who) {
        table.computeIfPresent(who, (k, r) -> --r.number == 0 ? null : r);
    }

    private boolean counted(Allowances allowances, Object key, Reason reason, HttpServletRequest request, HttpServletResponse response, Claim claim)
            throws IOException {
        long wait = allowances.take(key);
        if (wait > 0) {
            refuse(request, response, claim, reason, wait);
        }
        return wait == 0;
    }

    private void refuse(HttpServletRequest request, HttpServletResponse response, Claim claim, Reason reason, long wait) throws IOException {
        refusals.add(reason);
        response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(wait));
        response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        rules.tooMany(request, response, claim);
    }

    static boolean hasBody(HttpServletRequest request) {
        return request.getContentLengthLong() > 0 || request.getHeader(HttpHeaders.TRANSFER_ENCODING) != null;
    }
}
