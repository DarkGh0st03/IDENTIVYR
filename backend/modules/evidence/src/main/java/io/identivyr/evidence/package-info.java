/**
 * Evidence and audit ledger (M0.3, ledger v0).
 *
 * <p>Framework-free domain of the append-only ledger: the event model, canonical payloads, the
 * hash-chain encoding and chain verification, and the ports through which a runtime persists and
 * reads events. Persistence adapters live in the runtimes (the core's JDBC adapter), never here.
 *
 * <p>Two record classes share one ledger and one hash chain ({@link io.identivyr.evidence.RecordClass}):
 * audit events (who did what, when, with which outcome) and verification evidence (what was
 * observed or verified about a target). Evidence may reference audit events and vice versa through
 * related event ids. M0.3 records audit events only.
 *
 * <p>Guarantees and limits: docs/05-architecture-design/adr/ADR-035-platform-persistence-and-evidence-ledger.md.
 * Allowed dependencies are declared in modules/evidence/pom.xml and verified by architecture-tests.
 */
package io.identivyr.evidence;
