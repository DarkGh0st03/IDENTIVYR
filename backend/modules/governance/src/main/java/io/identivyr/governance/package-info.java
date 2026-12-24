/**
 * Governance rules and findings (M3-A, ADR-051): what is declared, compared with what is observed, as a pure
 * function. Read-only: nothing here changes a system, stores a finding or reads a source.
 *
 * <p>Three states are kept apart. The <b>desired</b> state is a versioned {@link io.identivyr.governance.Declarations}
 * document. The <b>observed</b> state is a {@link io.identivyr.governance.Facts} value that the core fills from the
 * projection and the correlation; the module defines these types and never sees theirs. The <b>previous</b> state is
 * what an earlier evaluation left open, and only {@link io.identivyr.governance.Comparison} looks at it.
 *
 * <p>The module is framework-free and depends on {@code model} and {@code access} only (ADR-032, ADR-046).
 */
package io.identivyr.governance;
