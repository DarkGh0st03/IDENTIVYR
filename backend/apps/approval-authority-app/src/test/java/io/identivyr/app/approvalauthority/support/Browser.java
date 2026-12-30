package io.identivyr.app.approvalauthority.support;

import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

/**
 * What the authority's pages need of a browser: cookies per host and port, {@code SameSite=Strict} cookies withheld from a
 * request that another site started, redirects, the page that goes on by itself, and forms with their hidden fields. It
 * sends {@code Secure} cookies to {@code http://localhost}, as browsers do.
 */
public final class Browser {

    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private static final Pattern REFRESH = Pattern.compile("http-equiv=\"refresh\" content=\"0;url=([^\"]*)\"");

    private record Cookie(String value, boolean strict) {
    }

    private final HttpClient http;
    private final Map<String, Map<String, Cookie>> cookies = new HashMap<>();
    /** Every {@code Set-Cookie} header received from the authority. */
    public final java.util.List<String> setCookies = new java.util.ArrayList<>();

    public Browser() {
        this(HTTP);
    }

    private Browser(HttpClient http) {
        this.http = http;
    }

    /** The browser of a person who clicks through every warning about a certificate. */
    public static Browser ofSomeoneWhoIgnoresWarnings() {
        try {
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, new TrustManager[] {new AnyCertificate()}, null);
            return new Browser(HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER)
                    .sslContext(context).build());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final class AnyCertificate extends X509ExtendedTrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String type, Socket socket) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type, Socket socket) {
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String type, SSLEngine engine) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type, SSLEngine engine) {
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String type) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type) {
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    public HttpResponse<String> get(String url) {
        return follow(send(url, null, false, Map.of()));
    }

    /** One request, no redirect followed. */
    public HttpResponse<String> once(String url) {
        return send(url, null, false, Map.of());
    }

    public HttpResponse<String> post(String url, Map<String, String> fields) {
        return follow(send(url, fields, false, Map.of()));
    }

    /** The answer to a form, no redirect followed. */
    public HttpResponse<String> postOnce(String url, Map<String, String> fields) {
        return send(url, fields, false, Map.of());
    }

    /** A form of another site, sent to this address: strict cookies stay behind. */
    public HttpResponse<String> crossSitePost(String url, Map<String, String> fields) {
        return send(url, fields, true, Map.of("Origin", "https://attacker.example"));
    }

    /** Presses a button of a page: the form with this action, with its hidden fields. */
    public HttpResponse<String> press(HttpResponse<String> page, String action) {
        Map<String, String> fields = fields(page.body(), action);
        return post(page.uri().resolve(action).toString(), fields);
    }

    public static boolean offers(HttpResponse<String> page, String action) {
        return page.body().contains(" action=\"" + action + "\"");
    }

    public static Map<String, String> fields(String html, String action) {
        Matcher form = Pattern.compile("<form method=\"post\" action=\"" + Pattern.quote(action) + "\">(.*?)</form>").matcher(html);
        if (!form.find()) {
            throw new AssertionError("no form for " + action);
        }
        Map<String, String> fields = new LinkedHashMap<>();
        Matcher input = Pattern.compile("name=\"([^\"]*)\" value=\"([^\"]*)\"").matcher(form.group(1));
        while (input.find()) {
            fields.put(input.group(1), input.group(2));
        }
        return fields;
    }

    /** Puts back a cookie that this browser once had, as whoever copied it would. */
    public void keep(String origin, String name, String value) {
        cookies.computeIfAbsent(URI.create(origin).getRawAuthority(), k -> new LinkedHashMap<>()).put(name, new Cookie(value, true));
    }

    public String cookie(String origin, String name) {
        Cookie c = cookies.getOrDefault(URI.create(origin).getRawAuthority(), Map.of()).get(name);
        return c == null ? null : c.value();
    }

    /** Follows redirects, and the page that goes on by itself. A redirect chain stays a request of the site that started it. */
    private HttpResponse<String> follow(HttpResponse<String> response) {
        String started = response.request().uri().getHost() + ":" + response.request().uri().getPort();
        boolean foreign = false;
        for (int i = 0; i < 10; i++) {
            String next;
            String location = response.headers().firstValue("Location").orElse(null);
            Matcher refresh = REFRESH.matcher(response.body());
            if (response.statusCode() / 100 == 3 && location != null) {
                next = location;
            } else if (response.statusCode() == 200 && refresh.find()) {
                next = refresh.group(1).replace("&amp;", "&");
                foreign = false;
                started = response.uri().getHost() + ":" + response.uri().getPort();
            } else {
                return response;
            }
            URI target = response.uri().resolve(next);
            foreign |= !(target.getHost() + ":" + target.getPort()).equals(started);
            response = send(target.toString(), null, foreign, Map.of());
        }
        throw new AssertionError("too many redirects");
    }

    private HttpResponse<String> send(String url, Map<String, String> fields, boolean foreign, Map<String, String> headers) {
        URI uri = URI.create(url);
        var request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(20));
        headers.forEach(request::header);
        Map<String, Cookie> jar = cookies.computeIfAbsent(uri.getRawAuthority(), k -> new LinkedHashMap<>());
        String sent = jar.entrySet().stream().filter(c -> !foreign || !c.getValue().strict()).map(c -> c.getKey() + "=" + c.getValue().value())
                .collect(Collectors.joining("; "));
        if (!sent.isEmpty()) {
            request.header("Cookie", sent);
        }
        if (fields != null) {
            request.header("Content-Type", "application/x-www-form-urlencoded").POST(HttpRequest.BodyPublishers.ofString(
                    fields.entrySet().stream().map(f -> encode(f.getKey()) + "=" + encode(f.getValue())).collect(Collectors.joining("&"))));
        }
        try {
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            for (String header : response.headers().allValues("Set-Cookie")) {
                setCookies.add(header);
                String[] pair = header.split(";", 2)[0].split("=", 2);
                if (pair[1].isEmpty() || header.contains("Max-Age=0")) {
                    jar.remove(pair[0]);
                } else {
                    jar.put(pair[0], new Cookie(pair[1], header.toLowerCase(java.util.Locale.ROOT).contains("samesite=strict")));
                }
            }
            return response;
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
