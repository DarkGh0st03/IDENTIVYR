package io.identivyr.app.core.security;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/**
 * Maps a validated admin access token to an authentication.
 *
 * <p>Authorities come only from the client roles of the core API audience
 * ({@code resource_access.<audience>.roles}), and only for roles on an explicit allowlist. Realm
 * roles, scopes and roles of other clients never grant anything. Unknown roles are ignored, so a
 * new role in Keycloak grants nothing until the core maps it here (deny by default).
 */
public final class AdminAuthoritiesConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    /** Keycloak client role, as issued in the token. */
    public static final String PLATFORM_ADMIN_ROLE = "platform-admin";

    /** Spring Security role name used in authorization rules ({@code hasRole}). */
    public static final String PLATFORM_ADMIN = "PLATFORM_ADMIN";

    private static final Map<String, String> ROLE_AUTHORITIES = Map.of(PLATFORM_ADMIN_ROLE, "ROLE_" + PLATFORM_ADMIN);

    private final String audience;

    public AdminAuthoritiesConverter(String audience) {
        this.audience = audience;
    }

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        return new JwtAuthenticationToken(jwt, authorities(jwt), jwt.getSubject());
    }

    /** Returns the allowlisted client roles found in the token, in token order. */
    public List<String> grantedRoles(Jwt jwt) {
        Set<String> granted = new LinkedHashSet<>();
        for (String role : clientRoles(jwt)) {
            if (ROLE_AUTHORITIES.containsKey(role)) {
                granted.add(role);
            }
        }
        return List.copyOf(granted);
    }

    private Collection<GrantedAuthority> authorities(Jwt jwt) {
        return grantedRoles(jwt).stream()
                .map(ROLE_AUTHORITIES::get)
                .<GrantedAuthority>map(SimpleGrantedAuthority::new)
                .toList();
    }

    private List<String> clientRoles(Jwt jwt) {
        if (!(jwt.getClaims().get("resource_access") instanceof Map<?, ?> resourceAccess)) {
            return List.of();
        }
        if (!(resourceAccess.get(audience) instanceof Map<?, ?> client)) {
            return List.of();
        }
        if (!(client.get("roles") instanceof Collection<?> roles)) {
            return List.of();
        }
        return roles.stream().filter(String.class::isInstance).map(String.class::cast).toList();
    }
}
