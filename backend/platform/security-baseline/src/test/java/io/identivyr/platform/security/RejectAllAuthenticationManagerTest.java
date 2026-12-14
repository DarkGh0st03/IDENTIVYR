package io.identivyr.platform.security;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.ProviderNotFoundException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

class RejectAllAuthenticationManagerTest {

    private final RejectAllAuthenticationManager manager = new RejectAllAuthenticationManager();

    @Test
    void rejectsUsernamePasswordAuthentication() {
        var attempt = UsernamePasswordAuthenticationToken.unauthenticated("admin", "admin");

        assertThatThrownBy(() -> manager.authenticate(attempt))
                .isInstanceOf(ProviderNotFoundException.class);
    }

    @Test
    void rejectsNullAuthentication() {
        assertThatThrownBy(() -> manager.authenticate(null))
                .isInstanceOf(ProviderNotFoundException.class);
    }
}
