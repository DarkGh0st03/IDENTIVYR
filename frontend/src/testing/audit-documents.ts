/*
 * Answers of the core's ledger API, recorded on 2026-12-23 from its integration test (AdminLedgerApiIT: the whole HTTP stack
 * with a real PostgreSQL) and copied unchanged. Every actor and event is from that test.
 */
import { AuditEventPage, LedgerVerification } from '../app/audit/audit.models';

export const EVENTS: AuditEventPage = {
  "events": [
    {
      "sequence": 1,
      "eventId": "5182a63d-aaed-40bb-9c01-4abac6872f11",
      "recordClass": "AUDIT",
      "eventType": "admin.session.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-23T13:56:36.918173Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "b0b2b232-acb9-4187-b532-74209c1f23f4",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "admin_session",
      "targetId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "outcome": "SUCCESS",
      "payload": "{}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "hash": "cf48203c26fccd78b0780e8aea9c69c1a7784ef4890aeb9bd2d30227da6f5286"
    },
    {
      "sequence": 2,
      "eventId": "757f8d2d-b86f-4159-b475-70ba8872338c",
      "recordClass": "AUDIT",
      "eventType": "admin.session.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-23T13:56:37.003025Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "e7dea661-6c28-4f78-9fcf-5274f395e8e3",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "admin_session",
      "targetId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "outcome": "SUCCESS",
      "payload": "{}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "cf48203c26fccd78b0780e8aea9c69c1a7784ef4890aeb9bd2d30227da6f5286",
      "hash": "494ca6376e6a1f4e58c91ab17ec49c6a79a3d356b32b35321887cc56c41a4cfe"
    },
    {
      "sequence": 3,
      "eventId": "4aaf2bf7-2c2f-49f0-9d05-6f66e68a876c",
      "recordClass": "AUDIT",
      "eventType": "admin.session.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-23T13:56:37.029979Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "5fa0a0dd-7c1e-4efb-a51b-1dd4a306d5c7",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "admin_session",
      "targetId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "outcome": "SUCCESS",
      "payload": "{}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "494ca6376e6a1f4e58c91ab17ec49c6a79a3d356b32b35321887cc56c41a4cfe",
      "hash": "7670c840535191392de589ad682ae48f01f8de7d69fc3520ad5f7313167a0fbd"
    },
    {
      "sequence": 4,
      "eventId": "20d687bb-bd6b-4346-988d-f979808d16d6",
      "recordClass": "AUDIT",
      "eventType": "admin.ledger.verify",
      "schemaVersion": 1,
      "occurredAt": "2026-12-23T13:56:37.088906Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "d07d21ca-f743-4d76-9bcc-152a14414d22",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "ledger",
      "targetId": "identivyr",
      "outcome": "SUCCESS",
      "payload": "{\"checkpoint\":\"NOT_PROVIDED\",\"eventCount\":3,\"findings\":0,\"lastSequence\":3,\"status\":\"VERIFIED\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "7670c840535191392de589ad682ae48f01f8de7d69fc3520ad5f7313167a0fbd",
      "hash": "f74a5bc829e0c1fef653bbd024f0baa8c7c0cfbd74707d6c08b0c2724f4d7033"
    },
    {
      "sequence": 5,
      "eventId": "bd465b4f-e9c2-44c2-ae63-cd496e33abbb",
      "recordClass": "AUDIT",
      "eventType": "admin.access.denied",
      "schemaVersion": 1,
      "occurredAt": "2026-12-23T13:56:37.136253Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "1d33dc82-a78a-4039-8154-829487c3dbf4",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "admin_api_endpoint",
      "targetId": "unmapped",
      "outcome": "DENIED",
      "payload": "{\"method\":\"GET\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "f74a5bc829e0c1fef653bbd024f0baa8c7c0cfbd74707d6c08b0c2724f4d7033",
      "hash": "d0ee9b6af7daef5131a83121fd3bcde9d18355be8f261cfd232c2f8ee4e76624"
    },
    {
      "sequence": 6,
      "eventId": "103bb420-a330-4bea-91c0-be0d1f2c3785",
      "recordClass": "AUDIT",
      "eventType": "admin.audit.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-23T13:56:37.159161Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "bfad8c4d-d253-45fe-a71d-40eff17ddb29",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "ledger",
      "targetId": "identivyr",
      "outcome": "SUCCESS",
      "payload": "{\"afterSequence\":0,\"limit\":2,\"returned\":2}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "d0ee9b6af7daef5131a83121fd3bcde9d18355be8f261cfd232c2f8ee4e76624",
      "hash": "5cb500da7a91a7ecff35c95a7cffe96ec172e44c860eef15b2abb59be4895e0c"
    }
  ],
  "nextAfter": 6
};

export const END: AuditEventPage = {
  "events": [],
  "nextAfter": 100000
};

export const VERIFIED: LedgerVerification = {
  "status": "VERIFIED",
  "hashVersion": 1,
  "verifiedAt": "2026-12-23T13:56:37.262615328Z",
  "eventCount": 8,
  "lastSequence": 8,
  "lastHash": "7e0a5eb2d9e0da6f1a9ec69f6625dcee6ec901b6bbe78f658062df9b2f8be1c1",
  "headSequence": 8,
  "headHash": "7e0a5eb2d9e0da6f1a9ec69f6625dcee6ec901b6bbe78f658062df9b2f8be1c1",
  "checkpoint": "NOT_PROVIDED",
  "findings": [],
  "totalFindings": 0,
  "limitations": [
    "Detects modified, reordered and deleted events, and events added at the end without the head, when they were changed outside the application's database role.",
    "Without an external checkpoint, deleting the newest events together with the head, or rewriting the whole ledger with recomputed hashes, cannot be detected: anyone who controls the database can do both.",
    "With a checkpoint recorded outside the database, rewriting or truncating the ledger up to that checkpoint is detected; events after the checkpoint keep the first limitation."
  ]
};

export const MATCHED: LedgerVerification = {
  "status": "VERIFIED",
  "hashVersion": 1,
  "verifiedAt": "2026-12-23T13:56:37.296664818Z",
  "eventCount": 9,
  "lastSequence": 9,
  "lastHash": "ff808782911e8160f6596a22fc76f1f560660418b481d58278b423f0374eabc7",
  "headSequence": 9,
  "headHash": "ff808782911e8160f6596a22fc76f1f560660418b481d58278b423f0374eabc7",
  "checkpoint": "MATCHED",
  "findings": [],
  "totalFindings": 0,
  "limitations": [
    "Detects modified, reordered and deleted events, and events added at the end without the head, when they were changed outside the application's database role.",
    "Without an external checkpoint, deleting the newest events together with the head, or rewriting the whole ledger with recomputed hashes, cannot be detected: anyone who controls the database can do both.",
    "With a checkpoint recorded outside the database, rewriting or truncating the ledger up to that checkpoint is detected; events after the checkpoint keep the first limitation."
  ]
};

export const REWRITTEN: LedgerVerification = {
  "status": "FAILED",
  "hashVersion": 1,
  "verifiedAt": "2026-12-23T13:56:37.325747785Z",
  "eventCount": 10,
  "lastSequence": 10,
  "lastHash": "9f201221bc1838f2294243081928bcc39e92953fff659277f72df106d7602a95",
  "headSequence": 10,
  "headHash": "9f201221bc1838f2294243081928bcc39e92953fff659277f72df106d7602a95",
  "checkpoint": "FAILED",
  "findings": [
    {
      "kind": "CHECKPOINT_MISMATCH",
      "sequence": 8,
      "detail": "event hash differs from the checkpoint"
    }
  ],
  "totalFindings": 1,
  "limitations": [
    "Detects modified, reordered and deleted events, and events added at the end without the head, when they were changed outside the application's database role.",
    "Without an external checkpoint, deleting the newest events together with the head, or rewriting the whole ledger with recomputed hashes, cannot be detected: anyone who controls the database can do both.",
    "With a checkpoint recorded outside the database, rewriting or truncating the ledger up to that checkpoint is detected; events after the checkpoint keep the first limitation."
  ]
};

export const BEYOND: LedgerVerification = {
  "status": "FAILED",
  "hashVersion": 1,
  "verifiedAt": "2026-12-23T13:56:37.353602686Z",
  "eventCount": 11,
  "lastSequence": 11,
  "lastHash": "0c8261aafda74f578306da0df60f8654859176c508e06a944b10a95e7991e3af",
  "headSequence": 11,
  "headHash": "0c8261aafda74f578306da0df60f8654859176c508e06a944b10a95e7991e3af",
  "checkpoint": "FAILED",
  "findings": [
    {
      "kind": "CHECKPOINT_BEYOND_HEAD",
      "sequence": 99999,
      "detail": "last event is 11"
    }
  ],
  "totalFindings": 1,
  "limitations": [
    "Detects modified, reordered and deleted events, and events added at the end without the head, when they were changed outside the application's database role.",
    "Without an external checkpoint, deleting the newest events together with the head, or rewriting the whole ledger with recomputed hashes, cannot be detected: anyone who controls the database can do both.",
    "With a checkpoint recorded outside the database, rewriting or truncating the ledger up to that checkpoint is detected; events after the checkpoint keep the first limitation."
  ]
};
