/*
 * Answers of the core to a search in the ledger, recorded on 2026-12-24 from its integration test (LedgerSearchIT: the whole HTTP
 * stack with a real PostgreSQL) and copied unchanged. Every actor and event is from that test. The comment is the question.
 */
import { AuditSearchPage } from '../app/audit/audit.models';

/** ?actorId=alice&limit=2 */
export const ALICE_REST: AuditSearchPage = {
  "events": [
    {
      "sequence": 1,
      "eventId": "1591ddd0-4cd3-4857-a6d2-de9b8bde7d50",
      "recordClass": "AUDIT",
      "eventType": "lab.binding.read",
      "schemaVersion": 1,
      "occurredAt": "2026-01-01T08:00:00.000000Z",
      "actorType": "HUMAN",
      "actorId": "alice",
      "correlationId": "c-1",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "test",
      "targetType": "role_binding",
      "targetId": "b-1",
      "outcome": "SUCCESS",
      "payload": "{}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "hash": "f4b149bbd4ef7d1c6a50c9c67213ec490bd763cfeb765a337c39284c487f660a"
    },
    {
      "sequence": 4,
      "eventId": "9b08ecd4-93dd-4e0c-9c5a-3cd4e5a3ddff",
      "recordClass": "AUDIT",
      "eventType": "lab.binding.delete",
      "schemaVersion": 1,
      "occurredAt": "2026-01-04T08:00:00.000000Z",
      "actorType": "HUMAN",
      "actorId": "alice",
      "correlationId": "c-3",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "test",
      "targetType": "role_binding",
      "targetId": "b-1",
      "outcome": "FAILURE",
      "payload": "{}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "7ca1eb5109002cff02f138a65209b1b9d69c6421c593fb4cab5bbe3db579b15e",
      "hash": "23d7cfe04b041ddb59ef6167fefe1dbf13044650a2e79d7e44ed7982ecd21b31"
    }
  ],
  "nextAfter": 4,
  "search": {
    "filters": [
      "actorId"
    ],
    "recordClass": "AUDIT",
    "through": 4,
    "lastSequence": 8,
    "complete": false
  }
};

/** ?actorId=rare&after=25000 */
export const NONE_YET: AuditSearchPage = {
  "events": [],
  "nextAfter": 50000,
  "search": {
    "filters": [
      "actorId"
    ],
    "recordClass": "AUDIT",
    "through": 50000,
    "lastSequence": 100001,
    "complete": false
  }
};

/** ?actorId=rare&after=75000 */
export const RARE_REST: AuditSearchPage = {
  "events": [
    {
      "sequence": 80000,
      "eventId": "74a21fef-07d3-4ad9-88a6-56b8f2fbc97e",
      "recordClass": "AUDIT",
      "eventType": "lab.binding.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-24T19:38:10.357560Z",
      "actorType": "HUMAN",
      "actorId": "rare",
      "correlationId": "c-80000",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "test",
      "targetType": "role_binding",
      "targetId": "b-80000",
      "outcome": "SUCCESS",
      "payload": "{\"text\":\"144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71144fdd8be8005ab7206deaaedc515e71\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "hash": "0000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "sequence": 85000,
      "eventId": "b0f762a7-bce3-41cd-a09f-4b308ab6307a",
      "recordClass": "AUDIT",
      "eventType": "lab.binding.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-24T19:38:10.357560Z",
      "actorType": "HUMAN",
      "actorId": "rare",
      "correlationId": "c-85000",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "test",
      "targetType": "role_binding",
      "targetId": "b-85000",
      "outcome": "SUCCESS",
      "payload": "{\"text\":\"dedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dcdedbbd60c592c7adb64f8ef8f0a025dc\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "hash": "0000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "sequence": 90000,
      "eventId": "7397f566-ba6e-488f-bc90-9465fe66fe09",
      "recordClass": "AUDIT",
      "eventType": "lab.binding.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-24T19:38:10.357560Z",
      "actorType": "HUMAN",
      "actorId": "rare",
      "correlationId": "c-90000",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "test",
      "targetType": "role_binding",
      "targetId": "b-90000",
      "outcome": "SUCCESS",
      "payload": "{\"text\":\"e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154e98ff526ad76393f7dfb9717aa548154\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "hash": "0000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "sequence": 95000,
      "eventId": "5da69486-7487-47c4-ae8b-b894c230bcb2",
      "recordClass": "AUDIT",
      "eventType": "lab.binding.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-24T19:38:10.357560Z",
      "actorType": "HUMAN",
      "actorId": "rare",
      "correlationId": "c-95000",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "test",
      "targetType": "role_binding",
      "targetId": "b-95000",
      "outcome": "SUCCESS",
      "payload": "{\"text\":\"4ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af34ad3c85dc488d46f5f91fa4fabee3af3\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "hash": "0000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "sequence": 100000,
      "eventId": "8e223549-2951-4500-a5aa-158770790aed",
      "recordClass": "AUDIT",
      "eventType": "lab.binding.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-24T19:38:10.357560Z",
      "actorType": "HUMAN",
      "actorId": "rare",
      "correlationId": "c-100000",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "test",
      "targetType": "role_binding",
      "targetId": "b-100000",
      "outcome": "SUCCESS",
      "payload": "{\"text\":\"14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b14ee22eaba297944c96afdbe5b16c65b\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "hash": "0000000000000000000000000000000000000000000000000000000000000000"
    }
  ],
  "nextAfter": 100000,
  "search": {
    "filters": [
      "actorId"
    ],
    "recordClass": "AUDIT",
    "through": 100000,
    "lastSequence": 100003,
    "complete": false
  }
};

/** ?actorId=rare&after=100000 */
export const NONE_AT_ALL: AuditSearchPage = {
  "events": [],
  "nextAfter": 100004,
  "search": {
    "filters": [
      "actorId"
    ],
    "recordClass": "AUDIT",
    "through": 100004,
    "lastSequence": 100004,
    "complete": true
  }
};

/** ?actorId=alice&after=500 */
export const AFTER_THE_END: AuditSearchPage = {
  "events": [],
  "nextAfter": 500,
  "search": {
    "filters": [
      "actorId"
    ],
    "recordClass": "AUDIT",
    "through": 500,
    "lastSequence": 8,
    "complete": true
  }
};

/** ?recordClass=EVIDENCE */
export const EVIDENCE: AuditSearchPage = {
  "events": [
    {
      "sequence": 3,
      "eventId": "92854a34-db02-4ab0-a33b-5e1a617e1780",
      "recordClass": "EVIDENCE",
      "eventType": "lab.evaluation.recorded",
      "schemaVersion": 1,
      "occurredAt": "2026-01-03T08:00:00.000000Z",
      "actorType": "HUMAN",
      "actorId": "alice",
      "correlationId": "c-1",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "test",
      "targetType": "role_binding",
      "targetId": "b-1",
      "outcome": "SUCCESS",
      "payload": "{}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "95d6cbef6118c8f78d652c88ef5b9572cd2e741d164cf302c6a457e1afd56380",
      "hash": "c1a088fca2afcc0304a869350f1753a9e43a99544d8770ec913b12a668ad0718"
    }
  ],
  "nextAfter": 8,
  "search": {
    "filters": [],
    "recordClass": "EVIDENCE",
    "through": 8,
    "lastSequence": 8,
    "complete": true
  }
};

/** ?outcome=DENIED */
export const DENIED: AuditSearchPage = {
  "events": [
    {
      "sequence": 2,
      "eventId": "03e1b8bb-f919-4a78-8124-61273be53f59",
      "recordClass": "AUDIT",
      "eventType": "lab.binding.read",
      "schemaVersion": 1,
      "occurredAt": "2026-01-02T08:00:00.000000Z",
      "actorType": "HUMAN",
      "actorId": "bob",
      "correlationId": "c-2",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "test",
      "targetType": "role_binding",
      "targetId": "b-2",
      "outcome": "DENIED",
      "payload": "{}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "1dd0544aa383c4e21045a25bd7692a6dba834a911e286632546a6e070b565c73",
      "hash": "76ab219a0284e1b4107452405e5d68ae17cd63bd955de4c34570b34bbcd3c217"
    }
  ],
  "nextAfter": 8,
  "search": {
    "filters": [
      "outcome"
    ],
    "recordClass": "AUDIT",
    "through": 8,
    "lastSequence": 8,
    "complete": true
  }
};
