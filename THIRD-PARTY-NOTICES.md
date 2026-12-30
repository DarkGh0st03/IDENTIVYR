# Third-party notices

## Files included in this repository

| Files | Component | License |
| --- | --- | --- |
| `backend/mvnw`, `backend/mvnw.cmd` | Apache Maven Wrapper 3.3.4 (script-only distribution), unmodified | Apache License 2.0; the license header is kept in each file |
| `backend/platform/test-support/src/main/resources/openapi/oas-3.1-schema-2022-10-07.json` | JSON Schema of the OpenAPI Specification 3.1, version of 2022-10-07, by the OpenAPI Initiative (https://spec.openapis.org/oas/3.1/schema/2022-10-07), as the Python package `openapi-spec-validator` distributes it; used by the tests only | Apache License 2.0 |

Notice of the Apache Maven Wrapper:

```text
Maven Wrapper
Copyright 2013-2025 The Apache Software Foundation

This product includes software developed at
The Apache Software Foundation (http://www.apache.org/).
```

Notice of the package `openapi-spec-validator`, from which the schema was taken:

```text
openapi-spec-validator
Copyright 2017-2021 Artur Maciag
```

The Apache License 2.0 is available at https://www.apache.org/licenses/LICENSE-2.0.

## Components obtained at build or run time

No other third-party source code or binary is committed to this repository. Maven and npm dependencies, the Maven distribution, container base images and CI tools are downloaded at build or run time under their own licenses and are not redistributed here. The CycloneDX SBOMs that CI produces for every run (artifacts `sbom-backend` and `sbom-frontend`) list the dependencies and their declared licenses.

## License of this repository

This repository does not yet include a license for its own code. See the [README](README.md#license).
