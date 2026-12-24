/*
 * Answers of the remediation API (M4-C), recorded in the laboratory on 2026-12-23 and copied unchanged: Kind, Keycloak, the
 * approval authority, the executor and the access verifier. Not there, because the laboratory did not reach them: a
 * correction the authority has not answered about yet, one that is approved and not executed yet, and the conclusion
 * UNKNOWN. Those are written by hand in remediation-documents.ts.
 */
import { RemediationDetail, RemediationList } from '../app/remediation/remediation.models';

export const LAB_PROPOSED: RemediationDetail = {
  "summary": {
    "operation": "53289d1d-3d21-4839-87e7-cea6e7aa1200",
    "finding": "G03:bb166a44a1fcb50e2df0a047d24cd64a981a28697e122b452662651b1776dd29",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-2",
    "binding": "idv-rem-only",
    "state": "PROPOSED",
    "conclusion": null,
    "authorityState": null,
    "outcome": null,
    "proposedAt": "2026-12-23T17:49:14.599239Z",
    "closedAt": null
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048154,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076954,\"finding\":\"G03:bb166a44a1fcb50e2df0a047d24cd64a981a28697e122b452662651b1776dd29\",\"name\":\"idv-rem-only\",\"namespace\":\"idv-ns-2\",\"operationId\":\"53289d1d-3d21-4839-87e7-cea6e7aa1200\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-read\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-only\",\"serviceAccountNamespace\":\"idv-ns-2\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"4977cade-ab84-40ab-b43f-f06bd7acecba\"}",
  "digest": "ac59dbf91b61a5826e38246835b50aa85c67275edc6dbe0a90f18bdf042426db",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-2/idv-rem-only what Role idv-rem-read gives it in namespace idv-ns-2, unless another binding gives the same.\nPermissions observed: 4.\n- get configmaps\n- list configmaps\n- get pods/log\n- list pods/log",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "list",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "list",
      "name": "",
      "allowed": null
    }
  ],
  "questionGaps": [],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.599239Z",
      "ledgerEventId": "4bd4de91-45f7-4343-83e4-c4e704646777"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_AWAITING_REQUESTER: RemediationDetail = {
  "summary": {
    "operation": "ee2097da-cd1b-4038-9a95-4d79f25020e7",
    "finding": "G03:b9a883b065b8c1b3529076119802173187b1cc4317ab1072e22bf0e05d2f8ac3",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-2",
    "binding": "idv-rem-second",
    "state": "SUBMITTED",
    "conclusion": null,
    "authorityState": "AWAITING_REQUESTER",
    "outcome": null,
    "proposedAt": "2026-12-23T17:49:14.437889Z",
    "closedAt": null
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048154,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076954,\"finding\":\"G03:b9a883b065b8c1b3529076119802173187b1cc4317ab1072e22bf0e05d2f8ac3\",\"name\":\"idv-rem-second\",\"namespace\":\"idv-ns-2\",\"operationId\":\"ee2097da-cd1b-4038-9a95-4d79f25020e7\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-read\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-second\",\"serviceAccountNamespace\":\"idv-ns-2\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"b415f9d5-6897-49f4-abb2-ce56c7709b9c\"}",
  "digest": "400e390ff40221433d1f6bc58c9a42127a80e80b07a4aee9197c3e3e45de6733",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-2/idv-rem-second what Role idv-rem-read gives it in namespace idv-ns-2, unless another binding gives the same.\nPermissions observed: 4.\n- get configmaps\n- list configmaps\n- get pods/log\n- list pods/log",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "list",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "list",
      "name": "",
      "allowed": null
    }
  ],
  "questionGaps": [],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.437889Z",
      "ledgerEventId": "afe63b90-7440-49a8-b111-fcf3cc4e4824"
    },
    {
      "number": 2,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.554103Z",
      "ledgerEventId": "3de7b781-c2f6-4299-9406-e8ba7ce1ffa7"
    },
    {
      "number": 3,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "AWAITING_REQUESTER",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.656888Z",
      "ledgerEventId": "de8c508f-a136-4c31-a65f-27b73923e602"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_VERIFYING: RemediationDetail = {
  "summary": {
    "operation": "53289d1d-3d21-4839-87e7-cea6e7aa1200",
    "finding": "G03:bb166a44a1fcb50e2df0a047d24cd64a981a28697e122b452662651b1776dd29",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-2",
    "binding": "idv-rem-only",
    "state": "VERIFYING",
    "conclusion": null,
    "authorityState": "CONCLUDED",
    "outcome": "APPLIED",
    "proposedAt": "2026-12-23T17:49:14.599239Z",
    "closedAt": null
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048154,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076954,\"finding\":\"G03:bb166a44a1fcb50e2df0a047d24cd64a981a28697e122b452662651b1776dd29\",\"name\":\"idv-rem-only\",\"namespace\":\"idv-ns-2\",\"operationId\":\"53289d1d-3d21-4839-87e7-cea6e7aa1200\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-read\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-only\",\"serviceAccountNamespace\":\"idv-ns-2\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"4977cade-ab84-40ab-b43f-f06bd7acecba\"}",
  "digest": "ac59dbf91b61a5826e38246835b50aa85c67275edc6dbe0a90f18bdf042426db",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-2/idv-rem-only what Role idv-rem-read gives it in namespace idv-ns-2, unless another binding gives the same.\nPermissions observed: 4.\n- get configmaps\n- list configmaps\n- get pods/log\n- list pods/log",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "list",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "list",
      "name": "",
      "allowed": null
    }
  ],
  "questionGaps": [],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.599239Z",
      "ledgerEventId": "4bd4de91-45f7-4343-83e4-c4e704646777"
    },
    {
      "number": 2,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.759091Z",
      "ledgerEventId": "78515626-79ce-42da-b21c-ed509f5e175c"
    },
    {
      "number": 3,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "AWAITING_REQUESTER",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.867749Z",
      "ledgerEventId": "9b2042ec-0fe4-4742-b117-538de49504fd"
    },
    {
      "number": 4,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "PENDING_APPROVAL",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:19.585739Z",
      "ledgerEventId": "b016f1e2-ccd8-4b28-94ac-de3a9823938a"
    },
    {
      "number": 5,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "APPROVED",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:20.791396Z",
      "ledgerEventId": "30911324-2dbb-4146-9590-e84d3204a556"
    },
    {
      "number": 6,
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:22.325051Z",
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:23.274292Z",
      "ledgerEventId": "020b0522-318b-42d4-b071-827d95286845"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_VERIFIED: RemediationDetail = {
  "summary": {
    "operation": "53289d1d-3d21-4839-87e7-cea6e7aa1200",
    "finding": "G03:bb166a44a1fcb50e2df0a047d24cd64a981a28697e122b452662651b1776dd29",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-2",
    "binding": "idv-rem-only",
    "state": "CLOSED",
    "conclusion": "VERIFIED",
    "authorityState": "CONCLUDED",
    "outcome": "APPLIED",
    "proposedAt": "2026-12-23T17:49:14.599239Z",
    "closedAt": "2026-12-23T17:50:10.169092Z"
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048154,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076954,\"finding\":\"G03:bb166a44a1fcb50e2df0a047d24cd64a981a28697e122b452662651b1776dd29\",\"name\":\"idv-rem-only\",\"namespace\":\"idv-ns-2\",\"operationId\":\"53289d1d-3d21-4839-87e7-cea6e7aa1200\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-read\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-only\",\"serviceAccountNamespace\":\"idv-ns-2\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"4977cade-ab84-40ab-b43f-f06bd7acecba\"}",
  "digest": "ac59dbf91b61a5826e38246835b50aa85c67275edc6dbe0a90f18bdf042426db",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-2/idv-rem-only what Role idv-rem-read gives it in namespace idv-ns-2, unless another binding gives the same.\nPermissions observed: 4.\n- get configmaps\n- list configmaps\n- get pods/log\n- list pods/log",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "get",
      "name": "",
      "allowed": "DENIED"
    },
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "list",
      "name": "",
      "allowed": "DENIED"
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "get",
      "name": "",
      "allowed": "DENIED"
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "list",
      "name": "",
      "allowed": "DENIED"
    }
  ],
  "questionGaps": [],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.599239Z",
      "ledgerEventId": "4bd4de91-45f7-4343-83e4-c4e704646777"
    },
    {
      "number": 2,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.759091Z",
      "ledgerEventId": "78515626-79ce-42da-b21c-ed509f5e175c"
    },
    {
      "number": 3,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "AWAITING_REQUESTER",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.867749Z",
      "ledgerEventId": "9b2042ec-0fe4-4742-b117-538de49504fd"
    },
    {
      "number": 4,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "PENDING_APPROVAL",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:19.585739Z",
      "ledgerEventId": "b016f1e2-ccd8-4b28-94ac-de3a9823938a"
    },
    {
      "number": 5,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "APPROVED",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:20.791396Z",
      "ledgerEventId": "30911324-2dbb-4146-9590-e84d3204a556"
    },
    {
      "number": 6,
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:22.325051Z",
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:23.274292Z",
      "ledgerEventId": "020b0522-318b-42d4-b071-827d95286845"
    },
    {
      "number": 7,
      "state": "CLOSED",
      "conclusion": "VERIFIED",
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:22.325051Z",
      "detail": null,
      "verification": {
        "allowed": 0,
        "conditions": {
          "accessRemoved": "SATISFIED",
          "bindingAbsent": "SATISFIED",
          "notRecreated": "SATISFIED"
        },
        "countsFrom": "2026-12-23T17:49:32.325051Z",
        "denied": 4,
        "gaps": [],
        "observationComplete": true,
        "observationRun": "bc6b4b3a-87ec-4575-90e4-481b2abc7649",
        "observationStartedAt": "2026-12-23T17:50:07.115282Z",
        "questions": 4,
        "reviewAskedAt": "2026-12-23T17:49:57.336631Z",
        "reviewFinishedAt": "2026-12-23T17:49:57.352237Z",
        "unanswered": 0
      },
      "occurredAt": "2026-12-23T17:50:10.169092Z",
      "ledgerEventId": "ac67072a-550f-4164-bb5b-bc3049d09cbf"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_SECOND_BINDING: RemediationDetail = {
  "summary": {
    "operation": "ee2097da-cd1b-4038-9a95-4d79f25020e7",
    "finding": "G03:b9a883b065b8c1b3529076119802173187b1cc4317ab1072e22bf0e05d2f8ac3",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-2",
    "binding": "idv-rem-second",
    "state": "CLOSED",
    "conclusion": "NOT_SATISFIED",
    "authorityState": "CONCLUDED",
    "outcome": "APPLIED",
    "proposedAt": "2026-12-23T17:49:14.437889Z",
    "closedAt": "2026-12-23T17:50:10.017589Z"
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048154,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076954,\"finding\":\"G03:b9a883b065b8c1b3529076119802173187b1cc4317ab1072e22bf0e05d2f8ac3\",\"name\":\"idv-rem-second\",\"namespace\":\"idv-ns-2\",\"operationId\":\"ee2097da-cd1b-4038-9a95-4d79f25020e7\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-read\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-second\",\"serviceAccountNamespace\":\"idv-ns-2\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"b415f9d5-6897-49f4-abb2-ce56c7709b9c\"}",
  "digest": "400e390ff40221433d1f6bc58c9a42127a80e80b07a4aee9197c3e3e45de6733",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-2/idv-rem-second what Role idv-rem-read gives it in namespace idv-ns-2, unless another binding gives the same.\nPermissions observed: 4.\n- get configmaps\n- list configmaps\n- get pods/log\n- list pods/log",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "get",
      "name": "",
      "allowed": "ALLOWED"
    },
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "list",
      "name": "",
      "allowed": "ALLOWED"
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "get",
      "name": "",
      "allowed": "ALLOWED"
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "list",
      "name": "",
      "allowed": "ALLOWED"
    }
  ],
  "questionGaps": [],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.437889Z",
      "ledgerEventId": "afe63b90-7440-49a8-b111-fcf3cc4e4824"
    },
    {
      "number": 2,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.554103Z",
      "ledgerEventId": "3de7b781-c2f6-4299-9406-e8ba7ce1ffa7"
    },
    {
      "number": 3,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "AWAITING_REQUESTER",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.656888Z",
      "ledgerEventId": "de8c508f-a136-4c31-a65f-27b73923e602"
    },
    {
      "number": 4,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "PENDING_APPROVAL",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:19.567046Z",
      "ledgerEventId": "827a490f-74e0-4b73-9ea5-9396e6d20c31"
    },
    {
      "number": 5,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "APPROVED",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:20.760483Z",
      "ledgerEventId": "e68582ef-33bd-4406-b2a6-7d3aafedcb10"
    },
    {
      "number": 6,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "EXECUTING",
      "attempt": 1,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:22.170327Z",
      "ledgerEventId": "a7b39eca-7a36-4e8c-b4d2-32ab0abc77ff"
    },
    {
      "number": 7,
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:22.230031Z",
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:23.254345Z",
      "ledgerEventId": "92982a98-6403-4263-b2cd-3b9efd10c838"
    },
    {
      "number": 8,
      "state": "CLOSED",
      "conclusion": "NOT_SATISFIED",
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:22.230031Z",
      "detail": null,
      "verification": {
        "allowed": 4,
        "conditions": {
          "accessRemoved": "VIOLATED",
          "bindingAbsent": "SATISFIED",
          "notRecreated": "SATISFIED"
        },
        "countsFrom": "2026-12-23T17:49:32.230031Z",
        "denied": 0,
        "gaps": [],
        "observationComplete": true,
        "observationRun": "bc6b4b3a-87ec-4575-90e4-481b2abc7649",
        "observationStartedAt": "2026-12-23T17:50:07.115282Z",
        "questions": 4,
        "reviewAskedAt": "2026-12-23T17:49:49.217773Z",
        "reviewFinishedAt": "2026-12-23T17:49:57.317967Z",
        "stillGivenBy": [
          "ClusterRoleBinding idv-rem-second"
        ],
        "unanswered": 0
      },
      "occurredAt": "2026-12-23T17:50:10.017589Z",
      "ledgerEventId": "9516ef62-e2a8-4f8e-8b0a-d71a5d03f4fe"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_MADE_AGAIN: RemediationDetail = {
  "summary": {
    "operation": "cc95716a-3809-4efc-8935-38cab8318cc1",
    "finding": "G03:fb4740dc29083a66524653380db2015627b3699f059541484005f9ab068a7718",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-2",
    "binding": "idv-rem-again",
    "state": "CLOSED",
    "conclusion": "NOT_SATISFIED",
    "authorityState": "CONCLUDED",
    "outcome": "APPLIED",
    "proposedAt": "2026-12-23T17:49:14.747873Z",
    "closedAt": "2026-12-23T17:50:10.455008Z"
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048154,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076954,\"finding\":\"G03:fb4740dc29083a66524653380db2015627b3699f059541484005f9ab068a7718\",\"name\":\"idv-rem-again\",\"namespace\":\"idv-ns-2\",\"operationId\":\"cc95716a-3809-4efc-8935-38cab8318cc1\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-read\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-again\",\"serviceAccountNamespace\":\"idv-ns-2\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"6b84d54a-c8d4-4eda-8ae9-711c82aee9a4\"}",
  "digest": "aadcec422229ead732538c1411dc3427a5d03575afa227bd2165ea3c370d9aac",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-2/idv-rem-again what Role idv-rem-read gives it in namespace idv-ns-2, unless another binding gives the same.\nPermissions observed: 4.\n- get configmaps\n- list configmaps\n- get pods/log\n- list pods/log",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "get",
      "name": "",
      "allowed": "ALLOWED"
    },
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "list",
      "name": "",
      "allowed": "ALLOWED"
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "get",
      "name": "",
      "allowed": "ALLOWED"
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "list",
      "name": "",
      "allowed": "ALLOWED"
    }
  ],
  "questionGaps": [],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.747873Z",
      "ledgerEventId": "1bd3f2a2-a789-4fe0-8a0d-58d3d38ae30c"
    },
    {
      "number": 2,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.904242Z",
      "ledgerEventId": "b4f5558e-4539-4765-b382-70bcf34c9ead"
    },
    {
      "number": 3,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "AWAITING_REQUESTER",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:15.003375Z",
      "ledgerEventId": "61338044-921f-48a8-9754-afbd15c9bdb3"
    },
    {
      "number": 4,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "PENDING_APPROVAL",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:19.598245Z",
      "ledgerEventId": "8ea11e96-54be-4e6d-a194-7f9d0b231c7b"
    },
    {
      "number": 5,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "APPROVED",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:20.835183Z",
      "ledgerEventId": "cc9a41db-9cb4-49b7-81a8-bf0365f4ed7b"
    },
    {
      "number": 6,
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:22.430084Z",
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:23.302428Z",
      "ledgerEventId": "8c12410c-878c-43e2-b4f8-7e792431c8da"
    },
    {
      "number": 7,
      "state": "CLOSED",
      "conclusion": "NOT_SATISFIED",
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:22.430084Z",
      "detail": null,
      "verification": {
        "allowed": 4,
        "bindingOfThatName": "bb547343-0758-4bfb-ac1d-de9bac52dc0b",
        "conditions": {
          "accessRemoved": "VIOLATED",
          "bindingAbsent": "SATISFIED",
          "notRecreated": "VIOLATED"
        },
        "countsFrom": "2026-12-23T17:49:32.430084Z",
        "denied": 0,
        "gaps": [],
        "observationComplete": true,
        "observationRun": "bc6b4b3a-87ec-4575-90e4-481b2abc7649",
        "observationStartedAt": "2026-12-23T17:50:07.115282Z",
        "questions": 4,
        "reviewAskedAt": "2026-12-23T17:49:57.372668Z",
        "reviewFinishedAt": "2026-12-23T17:50:05.464215Z",
        "stillGivenBy": [
          "RoleBinding idv-ns-2/idv-rem-again"
        ],
        "unanswered": 0
      },
      "occurredAt": "2026-12-23T17:50:10.455008Z",
      "ledgerEventId": "69560bbb-6cb8-4efd-9ef1-77a829d3c9a4"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_PARTLY_NAMED: RemediationDetail = {
  "summary": {
    "operation": "e62fba61-2e97-48c1-a38c-2e49456294c3",
    "finding": "G03:ac87db6b31f8cdfc23f693df9d28bbbd5f6dd49c6160d55de9c33cb9f749802f",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-2",
    "binding": "idv-rem-part",
    "state": "CLOSED",
    "conclusion": "PARTIALLY_VERIFIED",
    "authorityState": "CONCLUDED",
    "outcome": "APPLIED",
    "proposedAt": "2026-12-23T17:49:14.215510Z",
    "closedAt": "2026-12-23T17:50:09.723904Z"
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048154,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076954,\"finding\":\"G03:ac87db6b31f8cdfc23f693df9d28bbbd5f6dd49c6160d55de9c33cb9f749802f\",\"name\":\"idv-rem-part\",\"namespace\":\"idv-ns-2\",\"operationId\":\"e62fba61-2e97-48c1-a38c-2e49456294c3\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-read\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-part\",\"serviceAccountNamespace\":\"idv-ns-2\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"31e4991d-c042-41b5-882f-6cf586967717\"}",
  "digest": "8f24d5d2bd175ea015047083e928f29d51078e3c0c0763ef018504291cb21348",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-2/idv-rem-part what Role idv-rem-read gives it in namespace idv-ns-2, unless another binding gives the same.\nPermissions observed: 4.\n- get configmaps\n- list configmaps\n- get pods/log\n- list pods/log",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "get",
      "name": "",
      "allowed": "DENIED"
    },
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "list",
      "name": "",
      "allowed": "DENIED"
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "get",
      "name": "",
      "allowed": "DENIED"
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "list",
      "name": "",
      "allowed": "DENIED"
    }
  ],
  "questionGaps": [],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.215510Z",
      "ledgerEventId": "f96183d6-c4f0-4e37-898e-0c68f8a0b870"
    },
    {
      "number": 2,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.287369Z",
      "ledgerEventId": "006f1714-4509-4c96-918c-5c197f8e6c0d"
    },
    {
      "number": 3,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "AWAITING_REQUESTER",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.357857Z",
      "ledgerEventId": "2ab06f1a-8f08-4a8d-a21e-0fc93dd4d587"
    },
    {
      "number": 4,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "PENDING_APPROVAL",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:19.543427Z",
      "ledgerEventId": "d1d6b393-b809-4ade-a437-7abecf3623a0"
    },
    {
      "number": 5,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "APPROVED",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:20.737042Z",
      "ledgerEventId": "ae28f28c-e526-4223-a44d-b6713a7279e2"
    },
    {
      "number": 6,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "EXECUTING",
      "attempt": 1,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:22.085329Z",
      "ledgerEventId": "83e02cc0-8501-4d68-a81a-c7f5e7374ec3"
    },
    {
      "number": 7,
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:22.128545Z",
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:22.153676Z",
      "ledgerEventId": "4872922b-f936-427a-b356-82e462672f44"
    },
    {
      "number": 8,
      "state": "CLOSED",
      "conclusion": "PARTIALLY_VERIFIED",
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:22.128545Z",
      "detail": null,
      "verification": {
        "allowed": 0,
        "conditions": {
          "accessRemoved": "UNDETERMINED",
          "bindingAbsent": "SATISFIED",
          "notRecreated": "SATISFIED"
        },
        "countsFrom": "2026-12-23T17:49:32.128545Z",
        "denied": 4,
        "gaps": [
          "NAMED_ACCESS_LEFT"
        ],
        "observationComplete": true,
        "observationRun": "bc6b4b3a-87ec-4575-90e4-481b2abc7649",
        "observationStartedAt": "2026-12-23T17:50:07.115282Z",
        "questions": 4,
        "reviewAskedAt": "2026-12-23T17:49:49.170980Z",
        "reviewFinishedAt": "2026-12-23T17:49:49.194472Z",
        "stillGivenBy": [
          "ClusterRoleBinding idv-rem-part"
        ],
        "unanswered": 0
      },
      "occurredAt": "2026-12-23T17:50:09.723904Z",
      "ledgerEventId": "fecfea0a-e2cf-4bea-a26d-e25814267462"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_WILDCARD: RemediationDetail = {
  "summary": {
    "operation": "3e734b88-bf7f-4661-85ef-36a1302a4bc4",
    "finding": "G03:4ae8c8d392bbca9175ff67a14ba5e19d7e8daf33d7366228d8774ea90e838c57",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-2",
    "binding": "idv-rem-any",
    "state": "CLOSED",
    "conclusion": "PARTIALLY_VERIFIED",
    "authorityState": "CONCLUDED",
    "outcome": "APPLIED",
    "proposedAt": "2026-12-23T17:49:13.615148Z",
    "closedAt": "2026-12-23T17:50:09.440591Z"
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048153,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076953,\"finding\":\"G03:4ae8c8d392bbca9175ff67a14ba5e19d7e8daf33d7366228d8774ea90e838c57\",\"name\":\"idv-rem-any\",\"namespace\":\"idv-ns-2\",\"operationId\":\"3e734b88-bf7f-4661-85ef-36a1302a4bc4\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-any\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-any\",\"serviceAccountNamespace\":\"idv-ns-2\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"1d73c8a8-842d-4643-87e6-42b9bc9936fb\"}",
  "digest": "daeabbfa749e14f986472efd2373e2634c3906cef8b2d43a1ea989cdcf76b271",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-2/idv-rem-any what Role idv-rem-any gives it in namespace idv-ns-2, unless another binding gives the same.\nPermissions observed: 1, and others that cannot be listed.\n- * configmaps",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "*",
      "name": "",
      "allowed": "DENIED"
    }
  ],
  "questionGaps": [
    "WILDCARD"
  ],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:13.615148Z",
      "ledgerEventId": "96beec02-33fa-450e-b4af-5e5c1d46f90a"
    },
    {
      "number": 2,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:13.788547Z",
      "ledgerEventId": "ca77bfde-eff3-4614-956e-c0f8c183b329"
    },
    {
      "number": 3,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "AWAITING_REQUESTER",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:13.892967Z",
      "ledgerEventId": "fc7cdff6-8705-46f5-bd34-1c59bfeff988"
    },
    {
      "number": 4,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "PENDING_APPROVAL",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:19.488029Z",
      "ledgerEventId": "35d48fcf-65fb-460e-a852-707ab89d55c3"
    },
    {
      "number": 5,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "APPROVED",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:20.694314Z",
      "ledgerEventId": "13487e45-ec2c-4490-a833-2c34d9d669c8"
    },
    {
      "number": 6,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "EXECUTING",
      "attempt": 1,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:21.967982Z",
      "ledgerEventId": "d5fc9529-25cb-4243-9de2-728b5defee6c"
    },
    {
      "number": 7,
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:21.998701Z",
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:22.067590Z",
      "ledgerEventId": "d9eb8270-8d11-4fab-9a22-5bdbfe01f5bc"
    },
    {
      "number": 8,
      "state": "CLOSED",
      "conclusion": "PARTIALLY_VERIFIED",
      "authorityState": "CONCLUDED",
      "attempt": 1,
      "outcome": "APPLIED",
      "reportedAt": "2026-12-23T17:49:21.998701Z",
      "detail": null,
      "verification": {
        "allowed": 0,
        "conditions": {
          "accessRemoved": "UNDETERMINED",
          "bindingAbsent": "SATISFIED",
          "notRecreated": "SATISFIED"
        },
        "countsFrom": "2026-12-23T17:49:31.998701Z",
        "denied": 1,
        "gaps": [
          "WILDCARD"
        ],
        "observationComplete": true,
        "observationRun": "bc6b4b3a-87ec-4575-90e4-481b2abc7649",
        "observationStartedAt": "2026-12-23T17:50:07.115282Z",
        "questions": 1,
        "reviewAskedAt": "2026-12-23T17:49:49.045467Z",
        "reviewFinishedAt": "2026-12-23T17:49:49.113647Z",
        "unanswered": 0
      },
      "occurredAt": "2026-12-23T17:50:09.440591Z",
      "ledgerEventId": "0ab55f96-21af-44f4-84bb-0706a50fbfeb"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_REJECTED: RemediationDetail = {
  "summary": {
    "operation": "4caaf3bd-625d-4887-9a65-d83830837762",
    "finding": "G03:8dc3e498f668184f58c7a61fa455b47fce236f25cbdd819cffe31dc1b2c084b0",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-2",
    "binding": "idv-rem-kept",
    "state": "CLOSED",
    "conclusion": "NOT_CHANGED",
    "authorityState": "REJECTED",
    "outcome": null,
    "proposedAt": "2026-12-23T17:49:13.964719Z",
    "closedAt": "2026-12-23T17:49:20.712146Z"
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048153,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076953,\"finding\":\"G03:8dc3e498f668184f58c7a61fa455b47fce236f25cbdd819cffe31dc1b2c084b0\",\"name\":\"idv-rem-kept\",\"namespace\":\"idv-ns-2\",\"operationId\":\"4caaf3bd-625d-4887-9a65-d83830837762\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-read\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-kept\",\"serviceAccountNamespace\":\"idv-ns-2\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"6b8fc523-0c10-49f9-a9cf-f5b82dcf4996\"}",
  "digest": "f415c3e4b82f56ddc313cd8922defd7a54b5c8805f27d230428d6b1c6b80bec1",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-2/idv-rem-kept what Role idv-rem-read gives it in namespace idv-ns-2, unless another binding gives the same.\nPermissions observed: 4.\n- get configmaps\n- list configmaps\n- get pods/log\n- list pods/log",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "list",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "list",
      "name": "",
      "allowed": null
    }
  ],
  "questionGaps": [],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:13.964719Z",
      "ledgerEventId": "9207bf9d-bc20-4b2d-8781-bab5b739e309"
    },
    {
      "number": 2,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.052797Z",
      "ledgerEventId": "1d70ff55-e38b-4a6f-8c6c-88bfa9e6862e"
    },
    {
      "number": 3,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "AWAITING_REQUESTER",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.126426Z",
      "ledgerEventId": "7af3198d-7d2c-450b-ab6c-12b390540810"
    },
    {
      "number": 4,
      "state": "SUBMITTED",
      "conclusion": null,
      "authorityState": "PENDING_APPROVAL",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:19.511604Z",
      "ledgerEventId": "fbc79ed0-ba48-4362-a7e9-3d770afc124e"
    },
    {
      "number": 5,
      "state": "CLOSED",
      "conclusion": "NOT_CHANGED",
      "authorityState": "REJECTED",
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:20.712146Z",
      "ledgerEventId": "817fab03-fa63-4dfe-9706-9d5cae68355a"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_NOT_COVERED: RemediationDetail = {
  "summary": {
    "operation": "136ff5f7-52d1-451e-9d38-75fbc5b2d205",
    "finding": "G03:fcc19755e59036de14b60927359ceb7c56becb7f4a8676afbadd69b4ad69e078",
    "condition": "NOT_APPROVED",
    "source": "k8s-lab",
    "namespace": "idv-ns-8",
    "binding": "idv-rem-protected",
    "state": "CLOSED",
    "conclusion": "NOT_ACCEPTED",
    "authorityState": null,
    "outcome": null,
    "proposedAt": "2026-12-23T17:49:14.921946Z",
    "closedAt": "2026-12-23T17:49:15.119697Z"
  },
  "document": "{\"clusterUid\":\"53f6822a-b833-49e6-b340-b92ab80cbb87\",\"createdAt\":1798048154,\"executor\":\"spiffe://identivyr.lab/executor/kubernetes\",\"expiresAt\":1798076954,\"finding\":\"G03:fcc19755e59036de14b60927359ceb7c56becb7f4a8676afbadd69b4ad69e078\",\"name\":\"idv-rem-protected\",\"namespace\":\"idv-ns-8\",\"operationId\":\"136ff5f7-52d1-451e-9d38-75fbc5b2d205\",\"requester\":\"5941c9c5-ebe2-4e01-8c3c-83b7246bce26\",\"roleKind\":\"Role\",\"roleName\":\"idv-rem-read\",\"schema\":\"identivyr.operation/1\",\"serviceAccountName\":\"idv-rem-protected\",\"serviceAccountNamespace\":\"idv-ns-8\",\"source\":\"k8s-lab\",\"type\":\"kubernetes.role-binding.delete\",\"uid\":\"7d7c6945-ba83-4a6a-8593-83d8bf37c296\"}",
  "digest": "cc7e1de1b8df3e084418233b2fbf7e1a5d74a09e77802015875e559aa46148d0",
  "impact": "Deleting this RoleBinding takes from ServiceAccount idv-ns-8/idv-rem-protected what Role idv-rem-read gives it in namespace idv-ns-8, unless another binding gives the same.\nPermissions observed: 4.\n- get configmaps\n- list configmaps\n- get pods/log\n- list pods/log",
  "requester": "5941c9c5-ebe2-4e01-8c3c-83b7246bce26",
  "observationRun": "e5327008-8cfe-4631-8564-dde5e821ddb6",
  "questions": [
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "configmaps",
      "subresource": "",
      "verb": "list",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "get",
      "name": "",
      "allowed": null
    },
    {
      "apiGroup": "",
      "resource": "pods",
      "subresource": "log",
      "verb": "list",
      "name": "",
      "allowed": null
    }
  ],
  "questionGaps": [],
  "events": [
    {
      "number": 1,
      "state": "PROPOSED",
      "conclusion": null,
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": null,
      "verification": null,
      "occurredAt": "2026-12-23T17:49:14.921946Z",
      "ledgerEventId": "267582e8-d952-4ad8-a536-8de1daa2d913"
    },
    {
      "number": 2,
      "state": "CLOSED",
      "conclusion": "NOT_ACCEPTED",
      "authorityState": null,
      "attempt": null,
      "outcome": null,
      "reportedAt": null,
      "detail": "not_covered",
      "verification": null,
      "occurredAt": "2026-12-23T17:49:15.119697Z",
      "ledgerEventId": "4012a0da-b837-4b13-8d7f-e561c2ae332f"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_LIST_VERIFYING: RemediationList = {
  "remediations": [
    {
      "operation": "136ff5f7-52d1-451e-9d38-75fbc5b2d205",
      "finding": "G03:fcc19755e59036de14b60927359ceb7c56becb7f4a8676afbadd69b4ad69e078",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-8",
      "binding": "idv-rem-protected",
      "state": "CLOSED",
      "conclusion": "NOT_ACCEPTED",
      "authorityState": null,
      "outcome": null,
      "proposedAt": "2026-12-23T17:49:14.921946Z",
      "closedAt": "2026-12-23T17:49:15.119697Z"
    },
    {
      "operation": "cc95716a-3809-4efc-8935-38cab8318cc1",
      "finding": "G03:fb4740dc29083a66524653380db2015627b3699f059541484005f9ab068a7718",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-again",
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:14.747873Z",
      "closedAt": null
    },
    {
      "operation": "53289d1d-3d21-4839-87e7-cea6e7aa1200",
      "finding": "G03:bb166a44a1fcb50e2df0a047d24cd64a981a28697e122b452662651b1776dd29",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-only",
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:14.599239Z",
      "closedAt": null
    },
    {
      "operation": "ee2097da-cd1b-4038-9a95-4d79f25020e7",
      "finding": "G03:b9a883b065b8c1b3529076119802173187b1cc4317ab1072e22bf0e05d2f8ac3",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-second",
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:14.437889Z",
      "closedAt": null
    },
    {
      "operation": "e62fba61-2e97-48c1-a38c-2e49456294c3",
      "finding": "G03:ac87db6b31f8cdfc23f693df9d28bbbd5f6dd49c6160d55de9c33cb9f749802f",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-part",
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:14.215510Z",
      "closedAt": null
    },
    {
      "operation": "4caaf3bd-625d-4887-9a65-d83830837762",
      "finding": "G03:8dc3e498f668184f58c7a61fa455b47fce236f25cbdd819cffe31dc1b2c084b0",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-kept",
      "state": "CLOSED",
      "conclusion": "NOT_CHANGED",
      "authorityState": "REJECTED",
      "outcome": null,
      "proposedAt": "2026-12-23T17:49:13.964719Z",
      "closedAt": "2026-12-23T17:49:20.712146Z"
    },
    {
      "operation": "3e734b88-bf7f-4661-85ef-36a1302a4bc4",
      "finding": "G03:4ae8c8d392bbca9175ff67a14ba5e19d7e8daf33d7366228d8774ea90e838c57",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-any",
      "state": "VERIFYING",
      "conclusion": null,
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:13.615148Z",
      "closedAt": null
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};

export const LAB_LIST_CLOSED: RemediationList = {
  "remediations": [
    {
      "operation": "136ff5f7-52d1-451e-9d38-75fbc5b2d205",
      "finding": "G03:fcc19755e59036de14b60927359ceb7c56becb7f4a8676afbadd69b4ad69e078",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-8",
      "binding": "idv-rem-protected",
      "state": "CLOSED",
      "conclusion": "NOT_ACCEPTED",
      "authorityState": null,
      "outcome": null,
      "proposedAt": "2026-12-23T17:49:14.921946Z",
      "closedAt": "2026-12-23T17:49:15.119697Z"
    },
    {
      "operation": "cc95716a-3809-4efc-8935-38cab8318cc1",
      "finding": "G03:fb4740dc29083a66524653380db2015627b3699f059541484005f9ab068a7718",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-again",
      "state": "CLOSED",
      "conclusion": "NOT_SATISFIED",
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:14.747873Z",
      "closedAt": "2026-12-23T17:50:10.455008Z"
    },
    {
      "operation": "53289d1d-3d21-4839-87e7-cea6e7aa1200",
      "finding": "G03:bb166a44a1fcb50e2df0a047d24cd64a981a28697e122b452662651b1776dd29",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-only",
      "state": "CLOSED",
      "conclusion": "VERIFIED",
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:14.599239Z",
      "closedAt": "2026-12-23T17:50:10.169092Z"
    },
    {
      "operation": "ee2097da-cd1b-4038-9a95-4d79f25020e7",
      "finding": "G03:b9a883b065b8c1b3529076119802173187b1cc4317ab1072e22bf0e05d2f8ac3",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-second",
      "state": "CLOSED",
      "conclusion": "NOT_SATISFIED",
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:14.437889Z",
      "closedAt": "2026-12-23T17:50:10.017589Z"
    },
    {
      "operation": "e62fba61-2e97-48c1-a38c-2e49456294c3",
      "finding": "G03:ac87db6b31f8cdfc23f693df9d28bbbd5f6dd49c6160d55de9c33cb9f749802f",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-part",
      "state": "CLOSED",
      "conclusion": "PARTIALLY_VERIFIED",
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:14.215510Z",
      "closedAt": "2026-12-23T17:50:09.723904Z"
    },
    {
      "operation": "4caaf3bd-625d-4887-9a65-d83830837762",
      "finding": "G03:8dc3e498f668184f58c7a61fa455b47fce236f25cbdd819cffe31dc1b2c084b0",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-kept",
      "state": "CLOSED",
      "conclusion": "NOT_CHANGED",
      "authorityState": "REJECTED",
      "outcome": null,
      "proposedAt": "2026-12-23T17:49:13.964719Z",
      "closedAt": "2026-12-23T17:49:20.712146Z"
    },
    {
      "operation": "3e734b88-bf7f-4661-85ef-36a1302a4bc4",
      "finding": "G03:4ae8c8d392bbca9175ff67a14ba5e19d7e8daf33d7366228d8774ea90e838c57",
      "condition": "NOT_APPROVED",
      "source": "k8s-lab",
      "namespace": "idv-ns-2",
      "binding": "idv-rem-any",
      "state": "CLOSED",
      "conclusion": "PARTIALLY_VERIFIED",
      "authorityState": "CONCLUDED",
      "outcome": "APPLIED",
      "proposedAt": "2026-12-23T17:49:13.615148Z",
      "closedAt": "2026-12-23T17:50:09.440591Z"
    }
  ],
  "authority": "http://approval.localhost:8083/approval"
};
