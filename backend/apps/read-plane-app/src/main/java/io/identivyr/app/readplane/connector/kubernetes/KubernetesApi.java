package io.identivyr.app.readplane.connector.kubernetes;

import io.identivyr.connector.spi.ConnectorException;
import io.identivyr.observation.ErrorClass;
import java.io.IOException;
import java.net.ConnectException;
import java.net.URLEncoder;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Pattern;
import javax.net.ssl.SSLException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads collections from the Kubernetes API: {@code GET} of one object, and paginated {@code LIST}
 * with {@code limit} and {@code continue}.
 *
 * <p>A paginated list is served from one snapshot at the resource version of its first page; every
 * page carries that version, and a page whose version differs makes the list {@linkplain
 * ListRead#consistent() inconsistent}. An expired continue token ({@code 410 Gone}) restarts the
 * whole list, at most {@value #LIST_ATTEMPTS} times; the API server's offer of an inconsistent
 * continuation is never taken. A list is returned whole or not at all.
 *
 * <p>Failures are classified: 401 and TLS failures stop discovery (the credential or the server's
 * identity is wrong, so nothing else can be trusted either); 403 is a target-side denial
 * ({@link ErrorClass#AUTHORIZATION}); 404 is reported to the caller; 429 and 5xx are retried, not before
 * the time that the server asks for in {@code Retry-After} nor after the run's deadline, then
 * reported as {@link ErrorClass#UNAVAILABLE}; time-outs as {@link ErrorClass#TIMEOUT}; connection
 * failures as {@link ErrorClass#UNAVAILABLE}. Response bodies are parsed and dropped: none is kept
 * or logged.
 */
final class KubernetesApi {

    static final int LIST_ATTEMPTS = 3;
    static final int REQUEST_ATTEMPTS = 3;
    static final int MAX_PAGES = 1000;

    private static final JsonMapper JSON = JsonMapper.builder().build();
    /** Resource versions are opaque; this bounds their form so that they fit a source locator. */
    static final Pattern RESOURCE_VERSION = Pattern.compile("[0-9A-Za-z._-]{1,64}");

    private final KubernetesTransport transport;
    private final Clock clock;
    private final Instant deadline;
    private final int pageSize;
    private final int maxItems;
    private final Duration backoff;

    KubernetesApi(KubernetesTransport transport, Clock clock, Instant deadline, int pageSize, int maxItems,
            Duration backoff) {
        this.transport = transport;
        this.clock = clock;
        this.deadline = deadline;
        this.pageSize = pageSize;
        this.maxItems = maxItems;
        this.backoff = backoff;
    }

    /** A collection that could not be read: its classified problem code. */
    record Failure(ErrorClass errorClass, String code) {
    }

    /** One object, or not found, or a failure. */
    sealed interface GetRead permits Found, NotFound, GetFailed {
    }

    record Found(JsonNode object) implements GetRead {
    }

    record NotFound() implements GetRead {
    }

    record GetFailed(Failure failure) implements GetRead {
    }

    /** A whole list: its items, the resource version of the snapshot, and whether every page agreed on it. */
    sealed interface ListRead<T> permits Listed, ListFailed {
    }

    record Listed<T>(List<T> items, String resourceVersion, boolean consistent, int restarts) implements ListRead<T> {
    }

    record ListFailed<T>(Failure failure) implements ListRead<T> {
    }

    GetRead get(String path) throws ConnectorException, InterruptedException {
        Outcome o = request(path);
        return switch (o) {
            case Ok ok -> new Found(ok.body);
            case Status s when s.status == 404 -> new NotFound();
            case Status s -> new GetFailed(classify(s.status));
            case Failed f -> new GetFailed(f.failure);
        };
    }

    ListRead<JsonNode> list(String path) throws ConnectorException, InterruptedException {
        return list(path, Function.identity());
    }

    /** The list, of which only what {@code keep} returns stays in memory: it is called on each item as its page arrives. */
    <T> ListRead<T> list(String path, Function<JsonNode, T> keep) throws ConnectorException, InterruptedException {
        for (int attempt = 1; attempt <= LIST_ATTEMPTS; attempt++) {
            ListRead<T> read = listOnce(path, keep, attempt - 1);
            if (read != null) {
                return read;
            }
        }
        return new ListFailed<>(new Failure(ErrorClass.UNAVAILABLE, "kubernetes.list-expired"));
    }

    /** One pass over the pages, or {@code null} if the continue token expired (restart). */
    private <T> ListRead<T> listOnce(String path, Function<JsonNode, T> keep, int restarts) throws ConnectorException, InterruptedException {
        List<T> items = new ArrayList<>();
        String version = null;
        boolean consistent = true;
        String token = null;
        for (int page = 0; page < MAX_PAGES; page++) {
            String query = "?limit=" + pageSize + (token == null ? "" : "&continue=" + URLEncoder.encode(token, StandardCharsets.UTF_8));
            Outcome o = request(path + query);
            if (o instanceof Status s) {
                if (s.status == 410 && token != null) {
                    return null;
                }
                return new ListFailed<>(classify(s.status));
            }
            if (o instanceof Failed f) {
                return new ListFailed<>(f.failure);
            }
            JsonNode body = ((Ok) o).body;
            JsonNode pageItems = body.path("items");
            String pageVersion = text(body.path("metadata").path("resourceVersion")).orElse(null);
            if (!pageItems.isArray() || pageVersion == null || !RESOURCE_VERSION.matcher(pageVersion).matches()) {
                return new ListFailed<>(new Failure(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.invalid-response"));
            }
            if (version == null) {
                version = pageVersion;
            } else if (!version.equals(pageVersion)) {
                consistent = false;
            }
            for (JsonNode item : pageItems.values()) {
                if (items.size() >= maxItems) {
                    return new ListFailed<>(new Failure(ErrorClass.LIMIT_EXCEEDED, "kubernetes.too-many-items"));
                }
                items.add(keep.apply(item));
            }
            Optional<String> next = text(body.path("metadata").path("continue"));
            if (next.isEmpty()) {
                return new Listed<>(List.copyOf(items), version, consistent, restarts);
            }
            if (next.get().length() > 4096) {
                return new ListFailed<>(new Failure(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.invalid-response"));
            }
            token = next.get();
        }
        return new ListFailed<>(new Failure(ErrorClass.LIMIT_EXCEEDED, "kubernetes.too-many-pages"));
    }

    private sealed interface Outcome permits Ok, Status, Failed {
    }

    private record Ok(JsonNode body) implements Outcome {
    }

    private record Status(int status) implements Outcome {
    }

    private record Failed(Failure failure) implements Outcome {
    }

    /** Sends one request, retrying 429, 5xx and connection failures; stops discovery on 401 and TLS failures. */
    private Outcome request(String pathAndQuery) throws ConnectorException, InterruptedException {
        Failure last = null;
        Duration asked = Duration.ZERO;
        for (int attempt = 1; attempt <= REQUEST_ATTEMPTS; attempt++) {
            if (!clock.instant().isBefore(deadline)) {
                return new Failed(new Failure(ErrorClass.TIMEOUT, "discovery.deadline-reached"));
            }
            if (attempt > 1) {
                Duration own = backoff.multipliedBy(attempt - 1L);
                Duration wait = asked.compareTo(own) > 0 ? asked : own;
                if (!clock.instant().plus(wait).isBefore(deadline)) {
                    return new Failed(last); // The time that is left ends before the wait does.
                }
                Thread.sleep(wait);
                asked = Duration.ZERO;
            }
            KubernetesTransport.Response response;
            try {
                response = transport.get(pathAndQuery);
            } catch (SSLException e) {
                throw new ConnectorException(ErrorClass.AUTHENTICATION, "kubernetes.tls");
            } catch (HttpTimeoutException e) {
                last = new Failure(ErrorClass.TIMEOUT, "kubernetes.timeout");
                continue;
            } catch (ConnectException e) {
                last = new Failure(ErrorClass.UNAVAILABLE, "kubernetes.unreachable");
                continue;
            } catch (IOException e) {
                last = new Failure(ErrorClass.UNAVAILABLE, "kubernetes.io-error");
                continue;
            }
            int status = response.status();
            if (status == 401) {
                throw new ConnectorException(ErrorClass.AUTHENTICATION, "kubernetes.unauthenticated");
            }
            if (status == 429 || status >= 500) {
                last = classify(status);
                asked = response.retryAfter();
                continue;
            }
            if (status != 200) {
                return new Status(status);
            }
            try {
                JsonNode body = JSON.readTree(response.body());
                if (body == null || !body.isObject()) {
                    return new Failed(new Failure(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.invalid-response"));
                }
                return new Ok(body);
            } catch (JacksonException e) {
                return new Failed(new Failure(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.invalid-response"));
            }
        }
        return new Failed(last);
    }

    static Failure classify(int status) {
        return switch (status) {
            case 403 -> new Failure(ErrorClass.AUTHORIZATION, "kubernetes.forbidden");
            case 404 -> new Failure(ErrorClass.CONFIGURATION, "kubernetes.not-found");
            case 410 -> new Failure(ErrorClass.UNAVAILABLE, "kubernetes.gone");
            case 429 -> new Failure(ErrorClass.UNAVAILABLE, "kubernetes.throttled");
            default -> status >= 500
                    ? new Failure(ErrorClass.UNAVAILABLE, "kubernetes.server-error")
                    : new Failure(ErrorClass.INVALID_SOURCE_DATA, "kubernetes.unexpected-status");
        };
    }

    static Optional<String> text(JsonNode node) {
        return node != null && node.isString() && !node.stringValue().isEmpty() ? Optional.of(node.stringValue()) : Optional.empty();
    }
}
