package io.identivyr.platform.security;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderNotFoundException;
import org.springframework.security.core.Authentication;

/** Authentication manager that rejects every authentication attempt. */
public final class RejectAllAuthenticationManager implements AuthenticationManager {

    @Override
    public Authentication authenticate(Authentication authentication) {
        throw new ProviderNotFoundException("No authentication mechanism is configured");
    }
}
