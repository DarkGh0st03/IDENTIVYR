package io.identivyr.app.approvalauthority.operation;

import java.time.Instant;

/**
 * A person whose session the identity provider confirmed for one decision.
 *
 * @param id the stable subject identifier
 * @param name the user name, for people to read; decides nothing
 * @param authenticatedAt the last authentication with MFA
 * @param decideBefore the decision is not committed at or after this instant
 */
public record Person(String id, String name, Instant authenticatedAt, Instant decideBefore) {
}
