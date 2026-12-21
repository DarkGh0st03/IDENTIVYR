/**
 * Unified identity model and correlation (M1.4c, ADR-043, proposed).
 *
 * <p>Derives, from one {@link io.identivyr.observation.projection.CurrentStateProjection} session and an
 * explicit configuration, a classification of every principal and principal reference, and the
 * association of principals to organizational identities anchored on the authoritative identity source.
 * Everything here is a pure, read-only derivation: nothing is written, nothing is persisted, and nothing
 * is resolved by an arbitrary tie-breaker. Framework-free; allowed dependencies {@code model} and
 * {@code observation} (ADR-032, proposed amendment).
 */
package io.identivyr.identity;
