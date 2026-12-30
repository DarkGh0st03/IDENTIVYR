package io.identivyr.app.core.api;

import io.identivyr.app.core.governance.GovernanceReader;
import io.identivyr.app.core.identity.IdentityHistoryReader;
import io.identivyr.app.core.identity.IdentityService;
import io.identivyr.app.core.observation.JdbcObservationStore;
import io.identivyr.app.core.projection.JdbcCurrentStateProjection;
import io.identivyr.app.core.remediation.RemediationStoreUnavailableException;
import io.identivyr.evidence.LedgerUnavailableException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Error responses of the admin API controllers. Like the authentication errors
 * ({@code AdminApiErrorResponses}), they carry a status only and no body.
 *
 * <ul>
 *   <li>{@code 503}: the evidence ledger cannot be read or written. The operation fails closed: no
 *       result is returned for an operation whose audit event was not recorded (SR-029; the
 *       security architecture's "critical audit not persistable" rule).
 *   <li>{@code 503}: the governance history cannot be read (M3-C; never "no findings").
 *   <li>{@code 503}: the current-state projection cannot be read (nothing is concluded).
 *   <li>{@code 503}: the identity configuration does not match the projected sources (M1.4c; nothing is
 *       concluded).
 *   <li>{@code 429}: the identity evaluation capacity is in use (M1.4c; refused at once, not queued).
 *   <li>{@code 400}: an invalid request parameter.
 * </ul>
 */
@RestControllerAdvice(basePackageClasses = AdminApiExceptionHandler.class)
class AdminApiExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(AdminApiExceptionHandler.class);

    @ExceptionHandler(LedgerUnavailableException.class)
    ResponseEntity<Void> ledgerUnavailable(LedgerUnavailableException e) {
        LOG.warn("Admin API request failed closed: {}", e.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
    }

    @ExceptionHandler(JdbcObservationStore.ObservationStoreUnavailableException.class)
    ResponseEntity<Void> storeUnavailable(JdbcObservationStore.ObservationStoreUnavailableException e) {
        LOG.warn("Admin API request failed closed: {}", e.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
    }

    @ExceptionHandler(JdbcCurrentStateProjection.ProjectionUnavailableException.class)
    ResponseEntity<Void> projectionUnavailable(JdbcCurrentStateProjection.ProjectionUnavailableException e) {
        LOG.warn("Admin API request failed closed: {}", e.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
    }

    @ExceptionHandler(GovernanceReader.GovernanceUnavailableException.class)
    ResponseEntity<Void> governanceUnavailable(GovernanceReader.GovernanceUnavailableException e) {
        LOG.warn("Admin API request failed closed: {}", e.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
    }

    @ExceptionHandler(RemediationStoreUnavailableException.class)
    ResponseEntity<Void> remediationStoreUnavailable(RemediationStoreUnavailableException e) {
        LOG.warn("Admin API request failed closed: {}", e.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
    }

    @ExceptionHandler(IdentityController.IdentityConfigurationMismatchException.class)
    ResponseEntity<Void> identityConfigurationMismatch(IdentityController.IdentityConfigurationMismatchException e) {
        LOG.warn("Admin API request failed closed: {}", e.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
    }

    @ExceptionHandler(IdentityHistoryReader.HistoryUnavailableException.class)
    ResponseEntity<Void> identityHistoryUnavailable(IdentityHistoryReader.HistoryUnavailableException e) {
        LOG.warn("Admin API request failed closed: {}", e.getMessage());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build();
    }

    @ExceptionHandler(IdentityService.CapacityExhaustedException.class)
    ResponseEntity<Void> identityCapacity(IdentityService.CapacityExhaustedException e) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).build();
    }

    @ExceptionHandler(InvalidRequestException.class)
    ResponseEntity<Void> invalidRequest(InvalidRequestException e) {
        return ResponseEntity.badRequest().build();
    }
}
