/**
 * What an executor and a verifier must do with an approved operation (M4, ADR-052). Contracts and pure rules:
 * nothing here reaches a target.
 *
 * <ul>
 *   <li>{@link io.identivyr.remediation.ExecutionState} and {@link io.identivyr.remediation.ExecutionLedger}: the
 *       executor's durable record of each attempt, written before the target is touched.
 *   <li>{@link io.identivyr.remediation.PreconditionCheck}: whether the target is still what was approved.
 *   <li>{@link io.identivyr.remediation.VerificationResult}: whether the access is really gone, from fresh evidence.
 *   <li>{@link io.identivyr.remediation.NamespaceReading} and {@link io.identivyr.remediation.RolePermissions}: that
 *       evidence, from a new discovery and from the cluster's own answers (M4-C, ADR-054).
 * </ul>
 */
package io.identivyr.remediation;
