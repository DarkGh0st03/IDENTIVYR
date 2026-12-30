package io.identivyr.app.readplane.connector.midpoint;

import io.identivyr.app.readplane.connector.midpoint.MidpointTransport.Response;
import io.identivyr.app.readplane.connector.midpoint.Shape.Selected;
import io.identivyr.app.readplane.connector.midpoint.Shape.UnexpectedFieldException;
import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ErrorClass;
import java.io.IOException;
import java.net.http.HttpTimeoutException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.function.IntFunction;
import javax.net.ssl.SSLException;

/**
 * Asks midPoint and parses what it answers. Refusals for the moment (429, 5xx, time-outs, connection failures) are asked
 * again a few times, never before the time that the server names nor after the run's deadline; every question is a reading,
 * so asking twice does no harm. Anything else that is not an answer stops the run. A run that needs more requests than
 * allowed is refused, never cut short. No part of an answer is in an error or a log.
 */
final class MidpointApi {

    static final int ATTEMPTS = 3;
    private static final String LIST = "#ObjectListType";

    private final MidpointTransport transport;
    private final Clock clock;
    private final Instant deadline;
    private final int pageSize;
    private final int maxRequests;
    private final Duration backoff;
    private int requests;

    MidpointApi(MidpointTransport transport, Clock clock, Instant deadline, int pageSize, int maxRequests, Duration backoff) {
        this.transport = transport;
        this.clock = clock;
        this.deadline = deadline;
        this.pageSize = pageSize;
        this.maxRequests = maxRequests;
        this.backoff = backoff;
    }

    /** The answer to {@link Question#self}. */
    Selected self(Shape user) throws ConnectorException {
        return parse(new Shape(java.util.Map.of("user", user), Shape.Use.TAKE), answer(Question.self())).object("user");
    }

    /** One page, and how many objects there are in all. */
    record Page(List<Selected> objects, long total) {
    }

    Page search(Question question, Shape object) throws ConnectorException {
        Response r = answer(question);
        Selected list = parse(new Shape(java.util.Map.of("object", new Shape(java.util.Map.of("object", object, "@type", Shape.of()),
                Shape.Use.TAKE)), Shape.Use.TAKE), r).object("object");
        if (!list.text("@type").orElse("").endsWith(LIST) || r.total().isEmpty()) {
            throw invalid();
        }
        return new Page(list.objects("object"), r.total().getAsLong());
    }

    interface Entries {
        void entry(Selected s) throws ConnectorException;
    }

    /**
     * Every page of a search, and the count that midPoint gave last. The next page begins where this one was asked to end,
     * however many objects came: a short page is not the last one. The caller compares the count with what it got.
     */
    long pages(IntFunction<Question> page, Shape object, Entries entries) throws ConnectorException {
        for (int offset = 0;; offset = Math.addExact(offset, pageSize)) {
            Page read = search(page.apply(offset), object);
            for (Selected s : read.objects()) {
                entries.entry(s);
            }
            if (read.total() <= (long) offset + pageSize) {
                return read.total();
            }
        }
    }

    int pageSize() {
        return pageSize;
    }

    static ConnectorException invalid() {
        return new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "midpoint.invalid-response");
    }

    private static Selected parse(Shape shape, Response r) throws ConnectorException {
        try {
            return shape.read(r.body()).orElseThrow(MidpointApi::invalid);
        } catch (UnexpectedFieldException e) {
            throw new ConnectorException(ErrorClass.AUTHORIZATION, "midpoint.unexpected-field");
        }
    }

    private Response answer(Question question) throws ConnectorException {
        Response r = send(question);
        return switch (r.status()) {
            case 200 -> r;
            case 401 -> throw new ConnectorException(ErrorClass.AUTHENTICATION, "midpoint.unauthenticated");
            case 403 -> throw new ConnectorException(ErrorClass.AUTHORIZATION, "midpoint.forbidden");
            // The only object that a search names and that may not exist is the resource of the directory.
            case 404 -> throw new ConnectorException(ErrorClass.CONFIGURATION, "midpoint.directory-resource-not-found");
            default -> throw new ConnectorException(ErrorClass.INVALID_SOURCE_DATA, "midpoint.unexpected-status");
        };
    }

    private Response send(Question question) throws ConnectorException {
        ConnectorException last = null;
        Duration asked = Duration.ZERO;
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            Duration own = backoff.multipliedBy(attempt - 1L);
            Duration wait = asked.compareTo(own) > 0 ? asked : own;
            if (!clock.instant().plus(wait).isBefore(deadline)) {
                throw last != null ? last : new ConnectorException(ErrorClass.TIMEOUT, "discovery.deadline-reached");
            }
            if (++requests > maxRequests) {
                throw new ConnectorException(ErrorClass.LIMIT_EXCEEDED, "midpoint.too-many-requests");
            }
            try {
                Thread.sleep(wait);
                Response r = transport.ask(question);
                if (r.status() != 429 && r.status() < 500) {
                    return r;
                }
                asked = r.retryAfter();
                last = new ConnectorException(ErrorClass.UNAVAILABLE, r.status() == 429 ? "midpoint.throttled" : "midpoint.server-error");
            } catch (MidpointTransport.TooLargeException e) {
                throw new ConnectorException(ErrorClass.LIMIT_EXCEEDED, "midpoint.answer-too-large");
            } catch (SSLException e) {
                throw new ConnectorException(ErrorClass.AUTHENTICATION, "midpoint.tls");
            } catch (HttpTimeoutException e) {
                last = new ConnectorException(ErrorClass.TIMEOUT, "midpoint.timeout");
            } catch (IOException e) {
                last = new ConnectorException(ErrorClass.UNAVAILABLE, "midpoint.unreachable");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ConnectorException(ErrorClass.INTERNAL, "discovery.interrupted");
            }
        }
        throw last;
    }
}
