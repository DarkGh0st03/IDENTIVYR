package io.identivyr.app.core.api;

import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.ApiWitness;
import java.nio.file.Path;

/** Compares every answer of the core in the tests with {@code docs/reference/openapi/core.openapi.json}. */
public final class CoreApiWitness extends ApiWitness {

    public static final Path FILE = Path.of("../../../docs/reference/openapi/core.openapi.json");

    public CoreApiWitness() {
        super(ApiDescription.read(FILE), "/api/", "/service/");
    }
}
