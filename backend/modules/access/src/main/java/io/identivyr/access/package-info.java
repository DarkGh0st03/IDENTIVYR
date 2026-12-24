/**
 * Effective access: the result model, the coverage rule for negative answers and the contract of the
 * evaluators (M2-2, ADR-044, ADR-046). Each evaluator has its own package.
 *
 * <p>The module is framework-free and depends on {@code model} and {@code observation} only; the build
 * enforces it (Maven Enforcer and the architecture-tests module). It must not depend on {@code identity}:
 * answers about a person are composed in the core.
 */
package io.identivyr.access;
