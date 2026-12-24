# Addresses of the approval authority

The [approval authority](architecture.md#approval-authority) has pages for people, under `/approval`, and a port for the core and the executors, under `/service/v1`, with mutual TLS.

`ApprovalRoutesIT` compares this table with the routes that the authority registers, method and path only. **Parameters, bodies and status codes are not compared.**

| Method and path | Who calls it | What it does |
| --- | --- | --- |
| `GET /approval` | A person | The operations, and the halt |
| `GET /approval/operations/{id}` | A person | One operation, with the decisions that this person can take |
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

The sign-in uses two more addresses, `/approval/sign-in/…` and `/approval/callback`. They belong to the security filters: the table and its test do not cover them. The bodies are not described here: see the classes of the [authority's channel](../backend/apps/approval-authority-app/src/main/java/io/identivyr/app/approvalauthority/channel).
