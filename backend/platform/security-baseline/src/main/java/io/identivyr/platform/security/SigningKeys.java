package io.identivyr.platform.security;

import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.RemoteKeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.net.URI;
import java.text.ParseException;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongSupplier;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestOperations;

/**
 * The public keys with which the identity provider signs. They are read when a token needs one that is not here, and at
 * most twice in ten seconds: anybody can write a token with a name of a key that does not exist (ADR-064).
 *
 * <p>Keys that are here answer at once, whatever happens to the others. A token whose key could not be read now is not a
 * wrong token: {@link KeySourceException}, and the programs answer 503.
 */
public final class SigningKeys implements JWKSource<SecurityContext> {

    /** After this a key that was withdrawn is no longer accepted. */
    static final Duration KEPT = Duration.ofMinutes(5);
    static final Duration INTERVAL = Duration.ofSeconds(10);
    static final int READS = 2;
    /** Requests that wait for one that is reading. */
    private static final int WAITING = 20;

    private record Keys(JWKSet set, long read) {
    }

    private final URI address;
    private final RestOperations requests;
    private final LongSupplier nanos;
    private final ReentrantLock reading = new ReentrantLock();
    private final Semaphore waiting = new Semaphore(WAITING);
    private final Deque<Long> reads = new ArrayDeque<>();
    private volatile Keys keys;

    public SigningKeys(URI address, RestOperations requests) {
        this(address, requests, System::nanoTime);
    }

    SigningKeys(URI address, RestOperations requests, LongSupplier nanos) {
        this.address = address;
        this.requests = requests;
        this.nanos = nanos;
    }

    @Override
    public List<JWK> get(JWKSelector selector, SecurityContext context) throws KeySourceException {
        Keys before = keys;
        List<JWK> found = found(selector, before);
        if (!found.isEmpty()) {
            return found;
        }
        if (!waiting.tryAcquire()) {
            throw new RemoteKeySourceException("too many requests wait for the signing keys", null);
        }
        try {
            if (!reading.tryLock(INTERVAL.toNanos(), TimeUnit.NANOSECONDS)) {
                throw new RemoteKeySourceException("the signing keys take too long to read", null);
            }
            try {
                if (keys == before) {
                    keys = read();
                }
                return found(selector, keys);
            } finally {
                reading.unlock();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RemoteKeySourceException("interrupted", e);
        } finally {
            waiting.release();
        }
    }

    private List<JWK> found(JWKSelector selector, Keys in) {
        return in == null || nanos.getAsLong() - in.read() >= KEPT.toNanos() ? List.of() : selector.select(in.set());
    }

    private Keys read() throws KeySourceException {
        long now = nanos.getAsLong();
        while (!reads.isEmpty() && now - reads.peek() >= INTERVAL.toNanos()) {
            reads.remove();
        }
        if (reads.size() >= READS) {
            throw new RemoteKeySourceException("the signing keys were read a moment ago", null);
        }
        reads.add(now);
        try {
            String document = requests.getForObject(address, String.class);
            return new Keys(JWKSet.parse(document == null ? "" : document), now);
        } catch (RestClientException | ParseException e) {
            throw new RemoteKeySourceException("the signing keys could not be read", e);
        }
    }
}
