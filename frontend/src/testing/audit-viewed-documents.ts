/*
 * Answers of the core to "who looked at it" (ADR-065), recorded on 2026-12-29 from its integration test (ViewedObjectsIT: the whole
 * HTTP stack with a real PostgreSQL) and copied unchanged. Every account, person and event is from that test. The comment is the question.
 */
import { AuditSearchPage } from '../app/audit/audit.models';

/** ?objectSource=viewed-ad&objectType=ad.user&objectNativeId=rosalind.quillfeather */
export const ACCOUNT_FOUND: AuditSearchPage = {
  "events": [
    {
      "sequence": 1,
      "eventId": "705e6540-834a-4eb3-ace0-fb126831e0b3",
      "recordClass": "AUDIT",
      "eventType": "admin.identity.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-29T18:21:42.917771Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "46d16276-1100-4683-a855-0f9dcfccf29f",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "observed_object",
      "targetId": "v1.f07f7f86c441c561.41277a5d26e4ff4a4c406b83d46a4fb2352eb18f07827839a8a0af62312e7527",
      "outcome": "FAILURE",
      "payload": "{\"result\":\"busy\",\"source\":\"viewed-ad\",\"view\":\"principal\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "hash": "4747dde433e6acb5aff1798ce07098ef3cd9dd8984db7bc23af5559a58048cd1"
    }
  ],
  "nextAfter": 1,
  "search": {
    "filters": [
      "objectSource",
      "objectType",
      "objectNativeId"
    ],
    "recordClass": "AUDIT",
    "through": 1,
    "lastSequence": 1,
    "complete": true,
    "otherKeys": 0,
    "unnamed": 0
  }
};

/** ?objectSource=viewed-ad&objectType=ad.group&objectNativeId=rosalind.quillfeather */
export const NOTHING: AuditSearchPage = {
  "events": [],
  "nextAfter": 16,
  "search": {
    "filters": [
      "objectSource",
      "objectType",
      "objectNativeId"
    ],
    "recordClass": "AUDIT",
    "through": 16,
    "lastSequence": 16,
    "complete": true,
    "otherKeys": 0,
    "unnamed": 0
  }
};

/** ?objectIdentity=idv-identity%3Av1%3Allm5omooj5mbsnedaundioque2ju7zgw */
export const PERSON_FOUND: AuditSearchPage = {
  "events": [
    {
      "sequence": 8,
      "eventId": "785af88b-c2e2-45b0-ab51-7b419700ba8d",
      "recordClass": "AUDIT",
      "eventType": "admin.identity.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-29T18:21:43.622103Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "b9eab9b2-d5f5-47a2-9630-ae81168d1cc8",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "observed_identity",
      "targetId": "v1.f07f7f86c441c561.5abd0a482b8452091b4dbc00a50dc0ea419821abfe85b3f5331ce0d65a368360",
      "outcome": "SUCCESS",
      "payload": "{\"contentDigest\":\"cf26ccfca617c32a438d9fc03428df28a20179e1406da3be367e6f64d3be2632\",\"evaluatedAt\":\"2026-12-29T18:21:43.573256163Z\",\"evaluationContextDigest\":\"286caa541a46e2f2c20b58e9a602b820c766d206271f725692ac28700e957709\",\"returned\":5,\"view\":\"identity\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "3c31128b898e5b52e7e55c9d81a5098f613182aa81e3829f8da0fa5b1f1cc91e",
      "hash": "8c555a775b9f8370300522531f62ae56494caee7d6969bc4b5aeac72d63ac0b0"
    },
    {
      "sequence": 11,
      "eventId": "27248ab1-bcdf-45be-903b-54f0de0346b5",
      "recordClass": "AUDIT",
      "eventType": "admin.identity.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-29T18:21:43.762993Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "aa5756d1-b876-4200-b378-a46423862654",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "observed_identity",
      "targetId": "v1.f07f7f86c441c561.5abd0a482b8452091b4dbc00a50dc0ea419821abfe85b3f5331ce0d65a368360",
      "outcome": "SUCCESS",
      "payload": "{\"returned\":1,\"view\":\"history\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "e34d17c0b50d26cfe2a841827f3d143217a088eefa900b187dcad3bd0d10e88f",
      "hash": "26e735b852f6a3c26e626b3d686d56745075d6deb26f0dd7e9af9456d26b40db"
    }
  ],
  "nextAfter": 18,
  "search": {
    "filters": [
      "objectIdentity"
    ],
    "recordClass": "AUDIT",
    "through": 18,
    "lastSequence": 18,
    "complete": true,
    "otherKeys": 0,
    "unnamed": 0
  }
};

/** ?objectSource=viewed-ad&objectType=ad.user&objectNativeId=rosalind.quillfeather&eventType=admin.projection.read */
export const ACCOUNT_ACTION: AuditSearchPage = {
  "events": [
    {
      "sequence": 5,
      "eventId": "b36b5c43-5e11-44d3-835e-0da55293fc67",
      "recordClass": "AUDIT",
      "eventType": "admin.projection.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-29T18:21:43.483813Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "a99364d0-db87-493b-a2de-b375188a6064",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "observed_object",
      "targetId": "v1.f07f7f86c441c561.41277a5d26e4ff4a4c406b83d46a4fb2352eb18f07827839a8a0af62312e7527",
      "outcome": "SUCCESS",
      "payload": "{\"continued\":false,\"evaluatedAt\":\"2026-12-29T18:21:43.449480917Z\",\"limit\":50,\"returned\":0,\"source\":\"viewed-ad\",\"view\":\"neighbours\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "9209d42ee7785f6ceb8a06cf360fa169c5472ddab737c3842479690a03bb859c",
      "hash": "70f7370647486aa5b72f83e7d405b9120b603979e41d719363cdb5e744ddd757"
    }
  ],
  "nextAfter": 19,
  "search": {
    "filters": [
      "eventType",
      "objectSource",
      "objectType",
      "objectNativeId"
    ],
    "recordClass": "AUDIT",
    "through": 19,
    "lastSequence": 19,
    "complete": true,
    "otherKeys": 0,
    "unnamed": 0
  }
};

/** ?objectSource=viewed-ad&objectType=ad.user&objectNativeId=rosalind.quillfeather&actorId=somebody-else */
export const ACCOUNT_OTHERS: AuditSearchPage = {
  "events": [],
  "nextAfter": 21,
  "search": {
    "filters": [
      "actorId",
      "objectSource",
      "objectType",
      "objectNativeId"
    ],
    "recordClass": "AUDIT",
    "through": 21,
    "lastSequence": 21,
    "complete": true,
    "otherKeys": 0,
    "unnamed": 0
  }
};

/** ?objectSource=viewed-ad&objectType=ad.user&objectNativeId=rosalind.quillfeather */
export const KEY_GONE_ACCOUNT: AuditSearchPage = {
  "events": [
    {
      "sequence": 5,
      "eventId": "0cd46158-64ef-4687-baa2-53a8a90051d4",
      "recordClass": "AUDIT",
      "eventType": "admin.identity.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-29T18:21:46.849290Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "0d7fdb9b-0a37-410d-a2a0-72d08366f3bd",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "observed_object",
      "targetId": "v1.e1c26527146a7ec5.5990c7d548fa45f4cce494bad3193c406f4179cfea614b43da039d0083c81204",
      "outcome": "SUCCESS",
      "payload": "{\"contentDigest\":\"cf26ccfca617c32a438d9fc03428df28a20179e1406da3be367e6f64d3be2632\",\"evaluatedAt\":\"2026-12-29T18:21:46.770957669Z\",\"evaluationContextDigest\":\"6eed910ee320d238d44abc52064e695c0431ae385f240aab67da09fe0874b8c2\",\"returned\":3,\"source\":\"viewed-ad\",\"view\":\"principal\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "1b633ee3e478f43cb95ee86e5996b997bdf54184baaae2056f1f1c46c3f11226",
      "hash": "049441a8257ddc29dc578e27f67f59a17c76c492aace9f222734f743bfc4911c"
    }
  ],
  "nextAfter": 6,
  "search": {
    "filters": [
      "objectSource",
      "objectType",
      "objectNativeId"
    ],
    "recordClass": "AUDIT",
    "through": 6,
    "lastSequence": 6,
    "complete": true,
    "otherKeys": 2,
    "unnamed": 0
  }
};

/** ?objectSource=viewed-ad&objectType=ad.user&objectNativeId=nobody */
export const KEY_GONE_NOTHING: AuditSearchPage = {
  "events": [],
  "nextAfter": 7,
  "search": {
    "filters": [
      "objectSource",
      "objectType",
      "objectNativeId"
    ],
    "recordClass": "AUDIT",
    "through": 7,
    "lastSequence": 7,
    "complete": true,
    "otherKeys": 2,
    "unnamed": 0
  }
};

/** ?objectIdentity=idv-identity%3Av1%3Allm5omooj5mbsnedaundioque2ju7zgw */
export const KEY_GONE_PERSON: AuditSearchPage = {
  "events": [],
  "nextAfter": 8,
  "search": {
    "filters": [
      "objectIdentity"
    ],
    "recordClass": "AUDIT",
    "through": 8,
    "lastSequence": 8,
    "complete": true,
    "otherKeys": 1,
    "unnamed": 0
  }
};

/** ?objectSource=viewed-ad&objectType=ad.user&objectNativeId=rosalind.quillfeather&limit=1 */
export const FIRST_PART: AuditSearchPage = {
  "events": [
    {
      "sequence": 1,
      "eventId": "ff80e109-d179-44c6-b3c2-564e4a460e3e",
      "recordClass": "AUDIT",
      "eventType": "admin.identity.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-29T18:21:49.526970Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "2bed0bb8-a405-43a3-973d-d50b1c081f7d",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "observed_object",
      "targetId": "v1.f07f7f86c441c561.41277a5d26e4ff4a4c406b83d46a4fb2352eb18f07827839a8a0af62312e7527",
      "outcome": "SUCCESS",
      "payload": "{\"contentDigest\":\"cf26ccfca617c32a438d9fc03428df28a20179e1406da3be367e6f64d3be2632\",\"evaluatedAt\":\"2026-12-29T18:21:49.493179675Z\",\"evaluationContextDigest\":\"99b491e93aa278860c7f5d6b4764b55ad9e85a2b17f6f3ee91bae96c16e1bc44\",\"returned\":3,\"source\":\"viewed-ad\",\"view\":\"principal\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "0000000000000000000000000000000000000000000000000000000000000000",
      "hash": "3a40ba5b7267715a0a41f078d6fe383a908be848ac113f848d72421cf64b1737"
    }
  ],
  "nextAfter": 1,
  "search": {
    "filters": [
      "objectSource",
      "objectType",
      "objectNativeId"
    ],
    "recordClass": "AUDIT",
    "through": 1,
    "lastSequence": 3,
    "complete": false,
    "otherKeys": 0,
    "unnamed": 0
  }
};

/** ?objectSource=viewed-ad&objectType=ad.user&objectNativeId=rosalind.quillfeather&limit=1&after=1 */
export const SECOND_PART: AuditSearchPage = {
  "events": [],
  "nextAfter": 4,
  "search": {
    "filters": [
      "objectSource",
      "objectType",
      "objectNativeId"
    ],
    "recordClass": "AUDIT",
    "through": 4,
    "lastSequence": 4,
    "complete": true,
    "otherKeys": 1,
    "unnamed": 1
  }
};

/** ?objectSource=viewed-ad&objectType=ad.user&objectNativeId=rosalind.quillfeather */
export const OLDER_ACCOUNT: AuditSearchPage = {
  "events": [
    {
      "sequence": 6,
      "eventId": "443b6d27-51b0-4ced-ab70-246b640d7bc2",
      "recordClass": "AUDIT",
      "eventType": "admin.identity.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-29T18:21:49.796102Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "9e1cddb7-611d-4e73-b2dc-6718a2cb850b",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "observed_object",
      "targetId": "v1.f07f7f86c441c561.41277a5d26e4ff4a4c406b83d46a4fb2352eb18f07827839a8a0af62312e7527",
      "outcome": "SUCCESS",
      "payload": "{\"contentDigest\":\"cf26ccfca617c32a438d9fc03428df28a20179e1406da3be367e6f64d3be2632\",\"evaluatedAt\":\"2026-12-29T18:21:49.772757404Z\",\"evaluationContextDigest\":\"e759c78b7320a8175d60925edebf810a56a5640f3a286279879aab7678e7ba28\",\"returned\":3,\"source\":\"viewed-ad\",\"view\":\"principal\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "3beed80ab6fee0a6408efcd340bcba2122c4bc83a384c37b2220651a854eefb8",
      "hash": "63beb8e934e32a094c71228e56bc7ffc5ba6a5de30c62766d0fbc407243bb759"
    }
  ],
  "nextAfter": 7,
  "search": {
    "filters": [
      "objectSource",
      "objectType",
      "objectNativeId"
    ],
    "recordClass": "AUDIT",
    "through": 7,
    "lastSequence": 7,
    "complete": true,
    "otherKeys": 0,
    "unnamed": 2
  }
};

/** ?objectIdentity=idv-identity%3Av1%3Allm5omooj5mbsnedaundioque2ju7zgw */
export const OLDER_PERSON: AuditSearchPage = {
  "events": [
    {
      "sequence": 4,
      "eventId": "47ccb052-5d48-4c2c-a3b5-d2c353fbfd5d",
      "recordClass": "AUDIT",
      "eventType": "admin.identity.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-29T18:21:49.676650Z",
      "actorType": "HUMAN",
      "actorId": "alice",
      "correlationId": "c-old",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "identity",
      "targetId": "idv-identity:v1:llm5omooj5mbsnedaundioque2ju7zgw",
      "outcome": "SUCCESS",
      "payload": "{\"returned\":1,\"view\":\"identity\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "cc296c2ae7b67e31276596602109c22e4f549ce98a8435dc72fa7a573bbef46f",
      "hash": "d7d718f975b159588223dee8c0e695855a64da73685a2c48ff52082614a75f0d"
    },
    {
      "sequence": 7,
      "eventId": "e7d24267-98c0-4b86-9ed1-b6ad402ce588",
      "recordClass": "AUDIT",
      "eventType": "admin.identity.read",
      "schemaVersion": 1,
      "occurredAt": "2026-12-29T18:21:49.832338Z",
      "actorType": "HUMAN",
      "actorId": "8a0c2a1e-7d65-4d0b-9e57-3f6f1d6f2b10",
      "correlationId": "0b432246-a0cb-48fe-9f34-537f565123cc",
      "sourceComponent": "identivyr-core",
      "sourceChannel": "admin-api",
      "targetType": "observed_identity",
      "targetId": "v1.f07f7f86c441c561.5abd0a482b8452091b4dbc00a50dc0ea419821abfe85b3f5331ce0d65a368360",
      "outcome": "SUCCESS",
      "payload": "{\"contentDigest\":\"cf26ccfca617c32a438d9fc03428df28a20179e1406da3be367e6f64d3be2632\",\"evaluatedAt\":\"2026-12-29T18:21:49.809321177Z\",\"evaluationContextDigest\":\"c37cb6d1bbbaeb0169ea67344556c25299b286945fcc766fe17f069696857bd2\",\"returned\":5,\"view\":\"identity\"}",
      "relatedEventIds": [],
      "hashVersion": 1,
      "prevHash": "63beb8e934e32a094c71228e56bc7ffc5ba6a5de30c62766d0fbc407243bb759",
      "hash": "fc0f310e3fefa1fbd150ea66bc63f3823d4041a0c03bc6547f4452f59e11203e"
    }
  ],
  "nextAfter": 11,
  "search": {
    "filters": [
      "objectIdentity"
    ],
    "recordClass": "AUDIT",
    "through": 11,
    "lastSequence": 11,
    "complete": true,
    "otherKeys": 0,
    "unnamed": 0
  }
};
