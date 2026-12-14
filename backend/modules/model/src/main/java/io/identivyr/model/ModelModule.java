package io.identivyr.model;

/**
 * Module anchor for the model module.
 *
 * <p>Gives the module a compiled type so that build tooling and architecture tests can identify it.
 * It carries no behaviour.
 */
public final class ModelModule {

    /** Stable module name, matching the Maven artifactId. */
    public static final String NAME = "model";

    private ModelModule() {
    }
}
