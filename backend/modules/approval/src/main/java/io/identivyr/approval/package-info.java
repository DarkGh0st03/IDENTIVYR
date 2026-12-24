/**
 * Approval and grant contracts shared by the core, the executors and the Approval Authority (M4, ADR-052).
 *
 * <ul>
 *   <li>{@link io.identivyr.approval.RoleBindingDeletion}: the one operation of v1.0, as a canonical
 *       document. Its digest is what a person approves and what an executor carries out.
 *   <li>{@link io.identivyr.approval.ExecutionGrant}: permission for one attempt of one operation by one
 *       executor, for at most 60 seconds, signed by the authority ({@link io.identivyr.approval.GrantSigner})
 *       and checked by the executor itself ({@link io.identivyr.approval.GrantVerifier}).
 *   <li>{@link io.identivyr.approval.AttemptOutcome}: what an executor may report about an attempt.
 * </ul>
 *
 * <p>JDK only. The document and the grant are plain values: neither the core nor whoever stores or carries
 * them is trusted for their content.
 */
package io.identivyr.approval;
