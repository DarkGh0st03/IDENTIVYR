package io.identivyr.app.approvalauthority;

import io.identivyr.testsupport.api.ApiDescription;
import io.identivyr.testsupport.api.ApiWitness;
import java.nio.file.Path;

/** Compares every answer of the authority in the tests with {@code docs/reference/openapi/authority.openapi.json}. */
public final class AuthorityApiWitness extends ApiWitness {

    public static final Path FILE = Path.of("../../../docs/reference/openapi/authority.openapi.json");

    public AuthorityApiWitness() {
        super(ApiDescription.read(FILE), "/approval/", "/service/");
    }
}
