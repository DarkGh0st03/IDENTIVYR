package io.identivyr.app.core.api;

import io.identivyr.app.core.remediation.RemediationSwitch;
import org.springframework.context.annotation.Conditional;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The remediations of a core that does not offer them, which is the default: {@code 404}. Without a route the answer would be
 * the {@code 403} of the error page, and an administrator would be told that they are not one. It exists only while
 * {@link RemediationController} does not, and the same access rules are applied before it.
 */
@RestController
@Conditional(RemediationSwitch.Off.class)
class RemediationsNotOffered {

    @GetMapping({RemediationController.PATH, RemediationController.ONE_PATH})
    ResponseEntity<Void> read() {
        return ResponseEntity.notFound().build();
    }

    @PostMapping(RemediationController.PATH)
    ResponseEntity<Void> propose() {
        return ResponseEntity.notFound().build();
    }
}
