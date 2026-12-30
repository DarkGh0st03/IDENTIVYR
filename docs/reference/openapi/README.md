# OpenAPI descriptions

They describe the source tree that contains them.

| File | What it describes |
| --- | --- |
| [`core.openapi.json`](core.openapi.json) | The core: administration, delivery of the observations, and the two routes of the access verifier |
| [`authority.openapi.json`](authority.openapi.json) | The approval authority: its port for services, and the addresses, forms and statuses of its pages. The pages are for people and are not an API: their content is not described |

They are files of the repository. No program serves them, so an installation shows nothing more than before. The routes over mutual TLS have the security scheme `mutualTLS` and their own server. The answers about an access keep their own schemas, `access-evaluation-1`, `row-access-evaluation-1`, `inverse-access-evaluation-1`, `access-reach-evaluation-1`, `role-reach-evaluation-1`, `membership-reach-evaluation-1` and `access-steps-evaluation-1`: the description points to them, so a tool needs the whole repository, not one file.

## How they are kept true

**Every answer is compared.** In the integration tests of both programs a filter outside all the others copies each request and its answer. It sees also the answer to an error that no controller caught, which another filter writes. The class fails if an answer, an error included, has a status, header, content type or field that the description does not have, or lacks one that it has; if the program reads a parameter that is not described, or answers without reading one that is; or if it accepts a parameter or a JSON body that the description forbids. So a new route, status or field is noticed by the test that shows it, whoever writes it.

**Every part is shown.** With `@ShowsApi` a test class promises which parts of the description its answers have: each field, each field that may be absent, each null, each alternative, each status. It fails if one never came. `everyPartIsShown`, in `ApiRoutesIT` and `ApprovalRoutesIT`, fails for a part that no class promises. The parts of the core that no test can get are named there, each with its reason. The authority has none.

**Every body that is sent is tried.** For each route that takes JSON, `onlyTheDescribedFields`, `aBodyIsTakenOnlyWithTheDescribedFields` and `RemediationApiIT` start from a good body, leave out one field at a time, make it null, and add one that nobody knows. The program refuses exactly what the description forbids.

**No schema is open.** The comparison notices a field more only where the description says that there is no other. So the same two classes fail if an object of a body does not say it, if a list does not say what its items are, or if a schema says nothing. A map says what its values are.

**The rest** is in the same two classes: the files are valid by the official schema of OpenAPI 3.1; the routes, the parameters and the lists of names are those of the code, in both directions; each query parameter of the core takes the values at its limits and refuses those beyond.

`tools/mutation/api_description_core.py` and `api_description_authority.py` make one difference at a time, in the code or in a description. Those run on this source tree were all detected.

## To change a route

Change the description in the same commit. The message of the test names the route, the status and the field. Then promise the new part in the `@ShowsApi` of the class that shows it. **If the description and the program differ, find out which is wrong before you change either.**

## What they do not say

- **The meaning of a field.** The texts are written by hand and no test reads them.
- **Default values** of the parameters: written by hand.
- **Whether a code of an error can really come.** A code that is not described is detected if a test gets it. A code that is described and never comes is not.
- **All that the program refuses in a body.** Fields that are missing, null or unknown are compared. Lengths, patterns and limits of the values are not: the description may permit a value that the program refuses. Rules between values, such as a namespace for a request that needs one, are in the guides.
- **Compatibility** with another version: nothing is promised about it.
- `x-body-may-be-absent` is a word of these files, not of OpenAPI. An answer with it has a body in some cases and none in others: for example, none when the protection in front of the program writes it, or when the core does not offer remediations.

- `x-sign-in-first`, in the authority, is another. A browser that is not signed in is sent to sign in from every address of the pages, with `GET`, `HEAD` or `OPTIONS`, before it learns whether anything is there. So the description need not list those addresses.
- `HEAD` and `OPTIONS` are not listed. The tests compare a `HEAD` with the description of the `GET`. They permit an `OPTIONS` that names the methods of a described address and has no body.

The official schema, `oas-3.1-schema-2022-10-07.json`, is in the resources of the module `test-support` and in no program. It is the schema of the OpenAPI Initiative, under the Apache License 2.0, as the Python package `openapi-spec-validator` distributes it. It leaves the schemas inside a description unchecked: the tests read those themselves, and refuse a keyword that they do not know.
