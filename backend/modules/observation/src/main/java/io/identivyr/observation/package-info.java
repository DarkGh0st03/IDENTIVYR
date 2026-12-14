/**
 * Observation domain: what discovery saw, as distinct from derived identities and desired state.
 *
 * <ul>
 *   <li>An <em>observation</em> ({@link io.identivyr.observation.ObjectObservation},
 *       {@link io.identivyr.observation.RelationshipObservation}) is evidence about one source record,
 *       read once, in one run, with its provenance (source system, connector instance, run, locator,
 *       observation time) and its uncertainties.
 *   <li>An object's identity is its source system, object type and source-native id
 *       ({@link io.identivyr.observation.SourceObjectRef}); objects of different source systems are
 *       never the same object.
 *   <li>A run ({@link io.identivyr.observation.RunStart}, {@link io.identivyr.observation.RunCompletion})
 *       declares its mode, scope, consistency class and per-type coverage. Complete, partial, failed and
 *       unsupported coverage are explicit; an unsuccessful run is never evidence that something no
 *       longer exists.
 *   <li>Secret values are never observed ({@link io.identivyr.observation.SecretValuePolicy}).
 * </ul>
 *
 * <p>Framework-free: JDK and the model module only (ADR-032), verified by the architecture tests.
 */
package io.identivyr.observation;
