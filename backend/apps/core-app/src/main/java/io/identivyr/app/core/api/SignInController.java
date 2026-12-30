package io.identivyr.app.core.api;

import io.identivyr.app.core.security.AdminOidcProperties;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Where a person signs in (ADR-064): the issuer whose tokens this core accepts. The console asks for it before the sign-in,
 * so that the address is written in one place. It is public, as the redirect to Keycloak already shows it.
 */
@RestController
public class SignInController {

    public static final String PATH = "/api/v1/sign-in";

    private final SignIn signIn;

    public SignInController(AdminOidcProperties properties) {
        this.signIn = new SignIn(properties.issuerUri().toString());
    }

    @GetMapping(PATH)
    public ResponseEntity<SignIn> signIn() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(signIn);
    }

    /** @param issuer the exact {@code iss} of the accepted tokens; the addresses of the realm start with it */
    public record SignIn(String issuer) {
    }
}
