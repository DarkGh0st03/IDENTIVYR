package io.identivyr.app.core.console;

import io.identivyr.app.core.console.ConsoleFiles.File;
import io.identivyr.app.core.security.AdminOidcProperties;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer.CacheControlConfig;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.writers.CrossOriginOpenerPolicyHeaderWriter.CrossOriginOpenerPolicy;
import org.springframework.security.web.header.writers.CrossOriginResourcePolicyHeaderWriter.CrossOriginResourcePolicy;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerRequest;
import org.springframework.web.servlet.function.ServerResponse;

/**
 * Serves the production build of the console from the administrative port (H-1), so that the page and the API have one
 * origin, as with the development server. Off unless {@code identivyr.console.directory} is set.
 *
 * <p>The files are public: they hold no data, and the sign-in starts from them. Every path of the API and of the
 * management endpoints keeps its own rules.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnExpression("!'${identivyr.console.directory:}'.isBlank()")
public class ConsoleConfiguration {

    private static final List<String> RESERVED = List.of("/api", "/actuator", "/error");

    @Bean
    ConsoleFiles consoleFiles(@Value("${identivyr.console.directory}") Path directory) throws IOException {
        return ConsoleFiles.read(directory);
    }

    @Bean
    @Order(2)
    SecurityFilterChain consoleSecurityFilterChain(HttpSecurity http, ConsoleFiles files, AdminOidcProperties oidc) throws Exception {
        http.securityMatcher(request -> named(files, request.getMethod(), path(request), request.getHeader(HttpHeaders.ACCEPT)) != null)
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .headers(headers -> headers
                        .cacheControl(CacheControlConfig::disable)
                        .frameOptions(frame -> frame.deny())
                        .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.NO_REFERRER))
                        .permissionsPolicyHeader(permissions -> permissions.policy("camera=(), geolocation=(), microphone=(), payment=(), usb=()"))
                        .crossOriginOpenerPolicy(opener -> opener.policy(CrossOriginOpenerPolicy.SAME_ORIGIN))
                        .crossOriginResourcePolicy(resource -> resource.policy(CrossOriginResourcePolicy.SAME_ORIGIN))
                        .contentSecurityPolicy(csp -> csp.policyDirectives(policy(files.scripts(), oidc.issuerUri()))))
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    @Bean
    RouterFunction<ServerResponse> consoleRoutes(ConsoleFiles files) {
        return RouterFunctions.route(request -> file(files, request) != null, request -> {
            File file = file(files, request);
            // The page names the files of its own version: it is asked for again each time.
            CacheControl cache = file.unchanging() ? CacheControl.maxAge(Duration.ofDays(365)).cachePublic().immutable() : CacheControl.noStore();
            return ServerResponse.ok().cacheControl(cache).header(HttpHeaders.CONTENT_TYPE, file.type()).body(file.content());
        });
    }

    /**
     * Scripts: the build's own files and those written in its page. Styles: Angular adds those of each component to the
     * page, so inline ones are allowed. Connections: this server and Keycloak.
     */
    static String policy(List<String> scripts, URI issuer) {
        String keycloak = issuer.getScheme() + "://" + issuer.getRawAuthority();
        return "default-src 'none'; script-src 'self'" + (scripts.isEmpty() ? "" : " " + String.join(" ", scripts))
                + "; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' " + keycloak
                + "; base-uri 'self'; form-action 'none'; frame-ancestors 'none'";
    }

    private static File file(ConsoleFiles files, ServerRequest request) {
        HttpServletRequest servlet = request.servletRequest();
        return named(files, servlet.getMethod(), path(servlet), servlet.getHeader(HttpHeaders.ACCEPT));
    }

    /** The file of that name, or the page for an address inside the console, which only a browser that navigates asks for. */
    private static File named(ConsoleFiles files, String method, String path, String accept) {
        if (!method.equals(HttpMethod.GET.name()) && !method.equals(HttpMethod.HEAD.name())
                || RESERVED.stream().anyMatch(r -> path.equals(r) || path.startsWith(r + "/"))) {
            return null;
        }
        File file = files.files().get(path);
        return path.equals("/") || file == null && accept != null && accept.contains("text/html") ? files.files().get(ConsoleFiles.PAGE) : file;
    }

    private static String path(HttpServletRequest request) {
        return request.getRequestURI();
    }
}
