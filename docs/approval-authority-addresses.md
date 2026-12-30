# Addresses of the approval authority

The [approval authority](architecture.md#approval-authority) has pages for people, under `/approval`, and a port for the core and the executors, under `/service/v1`, with mutual TLS.

`ApprovalRoutesIT` compares this table with the routes that the authority registers, method and path only. The parameters, bodies, codes and statuses are in [`authority.openapi.json`](reference/openapi/authority.openapi.json), which the tests compare with every answer ([how](reference/openapi/README.md)).

| Method and path | Who calls it | What it does |
| --- | --- | --- |
| `GET /approval` | A person | The operations, and the halt |
| `GET /approval/operations/{id}` | A person | One operation, with the decisions that this person can take |
| `GET /approval/ledger` | A person | What this authority recorded, 50 records at a time, newest first. `before` goes on from a number |
| `GET /approval/ledger/verification` | A person | Verifies the hash chain of those records, on its own or against a position (`sequence` and `hash`) written down earlier |
| `POST /approval/operations/{id}/{decision}` | A person | `confirm`, `withdraw`, `approve`, `reject` or `revoke`. `digest` is the SHA-256 of the document that the page showed |
| `POST /approval/halt` | A person | Stops every new grant |
| `POST /approval/resume` | An approver | Lifts the halt |
| `POST /approval/sign-out` | A person | Ends the session here, then sends the person to the identity provider, which asks to confirm the end of its own |
| `GET /approval/style.css` | The browser | The style of the pages |
| `PUT /service/v1/operations/{id}` | The core | Submits an operation. 201, or 200 for the same one again |
| `GET /service/v1/operations/{id}` | The core | State and attempts of one operation |
| `PUT /service/v1/checkpoints/{sequence}` | The core | Records a position of the core's ledger |
| `GET /service/v1/work` | An executor | The operations that this executor may carry out |
| `PUT /service/v1/operations/{id}/attempts/{grantId}` | An executor | Asks for a grant. 201, or 200 for the same one again |
| `PUT /service/v1/operations/{id}/attempts/{grantId}/outcome` | An executor | Reports how the attempt ended |

**The records.** Both roles read them, without a recent MFA, like the operations. Refused decisions, refused positions of the core's ledger, kinds of record that the pages do not know, the recorded content and its hash, and who halted or resumed, are shown only to people who approve; the others read how many records a page leaves out. The list is not a verification. A verification reads every record and holds one database connection of five, so there is one at a time and a second one gets 503. An intact chain does not say that the records are true. Without a position kept elsewhere it does not rule out either that the whole ledger was rewritten, or cut from its end. Deletions appear as the executor reported them: its ledger is not on these pages. Nobody's reading is recorded.

The sign-in uses two more addresses, `/approval/sign-in/…` and `/approval/callback`. They belong to the security filters: the table and its test do not cover them. The bodies are in the description named above, and in the classes of the [authority's channel](../backend/apps/approval-authority-app/src/main/java/io/identivyr/app/approvalauthority/channel).
