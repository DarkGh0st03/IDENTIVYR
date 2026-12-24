/**
 * Remediations as the core sees them (M4-C, ADR-054): it proposes, follows and verifies. It cannot approve and it cannot
 * execute: the Approval Authority decides, the executor acts, and this package reads what they say and then looks for
 * itself, in a new discovery and in the cluster's own answers.
 *
 * <ul>
 *   <li>{@code RemediationService}: the proposal, and every later step. Each step is one transaction with its ledger event,
 *       taken again from the database after a restart.
 *   <li>{@code ClusterObservation}: the only place that reads Kubernetes facts, from the current-state projection.
 *   <li>{@code AuthorityClient}: the authority's channel for the core.
 *   <li>{@code RemediableFindings}: the open findings, owned by the governance package. A finding is never closed here.
 *   <li>{@code AccessReviewController}: the questions for the verifier, and its answers, on the service listener.
 * </ul>
 */
package io.identivyr.app.core.remediation;
