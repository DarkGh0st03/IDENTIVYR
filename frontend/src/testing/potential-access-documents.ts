/*
 * Answers with and without a potential access (M2-11-b), copied unchanged from core-app's test resources: recorded over HTTP from the
 * integration test, with a real store, the real evaluators and synthetic data. The first four have the direct access denied, the next
 * two not determinable, and one denied only under a hypothesis. Each constant is typed with its model, so the compiler checks the contract. Never edit by hand.
 */
import { AccessCapabilities, AccessEvaluation, InverseAccessEvaluation } from '../app/access/access.models';

export const POTENTIAL_CREATE_POD: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-227kz",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:runner"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "secrets",
      "subresource": null,
      "namespace": "a",
      "name": null,
      "url": null
    },
    "hypotheses": {
      "declaredGroups": null
    }
  },
  "layer": "L1",
  "outcome": "POTENTIAL",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.binding-subject/b1:1>cluster-steps-6-227kz/k8s.role-binding/b1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.binding-subject/b4:1>cluster-steps-6-227kz/k8s.role-binding/b4"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role-reference/namespace:a/k8s.role/pod-creator>cluster-steps-6-227kz/k8s.role/R-pod-creator"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role-reference/namespace:a/k8s.role/secret-reader>cluster-steps-6-227kz/k8s.role/R-secret-reader"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role/R-pod-creator>cluster-steps-6-227kz/k8s.policy-rule/R-pod-creator:1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role/R-secret-reader>cluster-steps-6-227kz/k8s.policy-rule/R-secret-reader:1"
    }
  ],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "k8s.binding-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:runner"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b4:1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "845e8b91-c368-4860-9813-0efb715433c2"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b4:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b4"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "efc34397-f4ad-48f5-b0fb-710008d650e4"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-ref",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b4"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/pod-creator"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "2034eb7e-ae52-46e7-a952-be1c587f1c80"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-name",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/pod-creator"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-pod-creator"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "93f94e93-043f-4be1-8b79-7cd783e57072"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-pod-creator"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-pod-creator:1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "6a501910-77cf-45f7-8573-21cc686d4b1d"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.policy-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-pod-creator:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "ecf20a9d-2c8f-4672-bd20-a93a59e358b1"
    },
    {
      "kind": "IDENTITY_SWITCH",
      "name": "create-pod-as",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:reader"
      },
      "applicability": "UNCERTAIN",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "ecf20a9d-2c8f-4672-bd20-a93a59e358b1"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.binding-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b1:1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "d8a7757e-fae5-454d-ba5e-a60b2db78ecf"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b1:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "24dee965-f18a-4cf4-9cc8-8fbd28f8cc1c"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-ref",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/secret-reader"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "193f04c7-fb59-4c1a-8f11-339c4a38007d"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-name",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/secret-reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "b89f2953-0eb0-437b-8ca3-5a844682d866"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "5b49ed33-5c3d-4584-a06a-29e8e1c863cb"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.policy-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"secrets\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "9ae23643-18fa-44ca-93e9-5a7609e1f098"
    }
  ],
  "residualConditions": [
    {
      "code": "pod-admitted",
      "detail": "system:serviceaccount:a:reader"
    },
    {
      "code": "pod-runs",
      "detail": "system:serviceaccount:a:reader"
    },
    {
      "code": "service-account-exists",
      "detail": "system:serviceaccount:a:reader"
    }
  ],
  "directAccess": {
    "outcome": "DENIED",
    "currency": "UNCERTAIN",
    "definitive": false,
    "conditionalOn": [],
    "reasons": [
      {
        "code": "cross-consistency-scope",
        "detail": ""
      }
    ],
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "contentDigest": "27dd5bc0864fc77a4319fa6f9f43fff447f4d31c593e82aef017eacde7598851"
  },
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.578390243Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "cluster-steps-6-227kz": "fdc7c07001248215d73ed3c420a23f53"
    },
    "evaluator": "kubernetes-rbac-potential",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "fbc11c517166d0fcad115e721943752fa834646f6dc1df0e3ef29a356fda04a3",
    "semantic": "8e1f408c55be8a9751e355041254c26afcbc34423f99bcc76d2d548b3c7d2eab",
    "content": "38e8c0e516a9944a22bf18f468e310a3c509a70fe13947599d48856bf76024c6",
    "context": "b55eb88e42e667a9e6594905a40095536bb18289ddff5d4072e98579edfcb0fe"
  },
  "limits": [
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "the groups of a user are not observed; a declared group is a hypothesis of the query and not a fact",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary",
    "another identity is looked for in one step only, which gives POTENTIAL: running a pod as a ServiceAccount that has the access, or impersonating it; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const POTENTIAL_IMPERSONATE: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-227kz",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:deputy"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "secrets",
      "subresource": null,
      "namespace": "a",
      "name": null,
      "url": null
    },
    "hypotheses": {
      "declaredGroups": null
    }
  },
  "layer": "L1",
  "outcome": "POTENTIAL",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.binding-subject/b1:1>cluster-steps-6-227kz/k8s.role-binding/b1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.binding-subject/b7:1>cluster-steps-6-227kz/k8s.role-binding/b7"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role-reference/namespace:a/k8s.role/deputy>cluster-steps-6-227kz/k8s.role/R-deputy"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role-reference/namespace:a/k8s.role/secret-reader>cluster-steps-6-227kz/k8s.role/R-secret-reader"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role/R-deputy>cluster-steps-6-227kz/k8s.policy-rule/R-deputy:1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role/R-secret-reader>cluster-steps-6-227kz/k8s.policy-rule/R-secret-reader:1"
    }
  ],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "k8s.binding-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:deputy"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b7:1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "58043b46-ea13-4433-9f6a-b0eea0b63550"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b7:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b7"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "c8f84dc0-9fb6-4ab3-a2a9-f5b1d357d717"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-ref",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b7"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/deputy"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "9be346e9-b556-4e86-9ec7-8c03c35de0f9"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-name",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/deputy"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-deputy"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "e9b4ad19-2766-4b21-a737-0e6fef327a3d"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-deputy"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-deputy:1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "e792ee2b-1dd3-4e04-bff9-b5e5314dde53"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.policy-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-deputy:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"serviceaccounts\",\"\",\"a\",\"reader\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "e915882f-497b-461b-8cd9-aa170f77f621"
    },
    {
      "kind": "IDENTITY_SWITCH",
      "name": "impersonate-service-account",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"serviceaccounts\",\"\",\"a\",\"reader\"]"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:reader"
      },
      "applicability": "UNCERTAIN",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "e915882f-497b-461b-8cd9-aa170f77f621"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.binding-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b1:1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "d8a7757e-fae5-454d-ba5e-a60b2db78ecf"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b1:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "24dee965-f18a-4cf4-9cc8-8fbd28f8cc1c"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-ref",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/secret-reader"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "193f04c7-fb59-4c1a-8f11-339c4a38007d"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-name",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/secret-reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "b89f2953-0eb0-437b-8ca3-5a844682d866"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "5b49ed33-5c3d-4584-a06a-29e8e1c863cb"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.policy-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"secrets\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "9ae23643-18fa-44ca-93e9-5a7609e1f098"
    }
  ],
  "residualConditions": [
    {
      "code": "requested-groups-impersonable",
      "detail": "system:serviceaccount:a:reader"
    }
  ],
  "directAccess": {
    "outcome": "DENIED",
    "currency": "UNCERTAIN",
    "definitive": false,
    "conditionalOn": [],
    "reasons": [
      {
        "code": "cross-consistency-scope",
        "detail": ""
      }
    ],
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "contentDigest": "76979215f78d1f68352530a5043e62267f5a0f3e99bfc5735f1636470a8b7613"
  },
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.702769506Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "cluster-steps-6-227kz": "fdc7c07001248215d73ed3c420a23f53"
    },
    "evaluator": "kubernetes-rbac-potential",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "2ce1be7cddee2dfd592629395ddc01ec73e9f4a5612ce5d68ddbde24a846647e",
    "semantic": "c96782450e9a33d1565ea49521ff85176d3f7171f844d885c5a0b321e643b104",
    "content": "7c53ae0966889b3e8b37419458610bfe6389e937ab4ef275cd5d636edff24472",
    "context": "8bc32100e8e16b5c9bf4d03cc1f7e66717adb981b593371b59d7282b2717b7cb"
  },
  "limits": [
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "the groups of a user are not observed; a declared group is a hypothesis of the query and not a fact",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary",
    "another identity is looked for in one step only, which gives POTENTIAL: running a pod as a ServiceAccount that has the access, or impersonating it; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const POTENTIAL_SET_ROLE: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "postgresql-privileges",
    "source": "database-steps-7-4ppvy",
    "subject": {
      "kind": "role",
      "nativeId": "16391"
    },
    "request": {
      "privilege": "SELECT",
      "type": "pg.relation",
      "nativeId": "schema:app.s/5.17000"
    },
    "hypotheses": {}
  },
  "layer": "L1",
  "outcome": "POTENTIAL",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": "database-steps-7-4ppvy/pg.relation/5.17000>database-steps-7-4ppvy/pg.relation/schema:app.s/5.17000"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "database-steps-7-4ppvy/pg.role/16390>database-steps-7-4ppvy/pg.acl-entry/relation:5.17000/16390/10"
    }
  ],
  "path": [
    {
      "kind": "MEMBERSHIP",
      "name": "pg.member",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16391"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "34fdf362-d580-4418-8e2f-70dd43771793"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "pg.membership",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m1"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "4b00dbe2-9a25-49ad-8f3b-c825fc87e5bf"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "pg.granted-role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m1"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "2128cb74-7ee7-4dc2-b403-fe10c1d30b9f"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "pg.role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "adf76999-638b-40e3-9194-fa5599876a19"
    },
    {
      "kind": "IDENTITY_SWITCH",
      "name": "set-role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "UNCERTAIN",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "adf76999-638b-40e3-9194-fa5599876a19"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "adf76999-638b-40e3-9194-fa5599876a19"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-grantee",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "132f7689-f605-49a7-8744-441d208d787d"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-entry",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "efd25429-11de-4e56-a395-173f6fd9ac57"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-on",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.relation",
        "nativeId": "5.17000"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "d4e97566-2f76-45fe-9779-7f6f3da6d236"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.relation",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.relation",
        "nativeId": "5.17000"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.relation",
        "nativeId": "schema:app.s/5.17000"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "03657c6e-7af9-4356-922c-44213c0973c1"
    }
  ],
  "residualConditions": [
    {
      "code": "session-runs-set-role",
      "detail": "16390"
    }
  ],
  "directAccess": {
    "outcome": "DENIED",
    "currency": "UNCERTAIN",
    "definitive": false,
    "conditionalOn": [],
    "reasons": [
      {
        "code": "cross-consistency-scope",
        "detail": ""
      },
      {
        "code": "identity-switch-available",
        "detail": "pg.role/16390"
      },
      {
        "code": "indirect-paths-not-modelled",
        "detail": ""
      }
    ],
    "evaluator": "postgresql-privileges",
    "evaluatorVersion": "1",
    "contentDigest": "58c4a3a9ab0e3561c694b3c168d4d43a8b02a5e4be6a1b71451c204d2095f29e"
  },
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.759940936Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "database-steps-7-4ppvy": "228eb6ceda421f5ba1ee2456c0b627b7"
    },
    "evaluator": "postgresql-privileges-potential",
    "evaluatorVersion": "1",
    "domain": {
      "access-hooks": "none",
      "server": "PostgreSQL 16 to 19, unmodified"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "5db2ce169e22c02a99775ee6bf32c69b56fb1ec4983178574084aaef050a6fcc",
    "semantic": "6114700ae43246a3a05f10d446544e0d645bcfd7a2973f274ecde1903584721e",
    "content": "47d69cd0c26d424e5b2a7a8e072d7f3a705fa1a2661de20f58b17b9dcc53cab3",
    "context": "84374a2aa5f95207d4d06de57dc317372e9632678b5d661dd85c2674f13f6433"
  },
  "limits": [
    "layer L1 only: one privilege on one object, not whether the role can log in, connect or read any row",
    "USAGE on the schema and CONNECT on the database are separate questions: a privilege on a table alone does not make it readable",
    "row security is not evaluated",
    "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
    "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
    "system catalogs are not evaluated",
    "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary",
    "another role is looked at in one step only, which gives POTENTIAL: SET ROLE to a role that has the privilege, or the grant to itself of one that it administers; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const POTENTIAL_SELF_GRANT: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "postgresql-privileges",
    "source": "database-steps-7-4ppvy",
    "subject": {
      "kind": "role",
      "nativeId": "16392"
    },
    "request": {
      "privilege": "SELECT",
      "type": "pg.relation",
      "nativeId": "schema:app.s/5.17000"
    },
    "hypotheses": {}
  },
  "layer": "L1",
  "outcome": "POTENTIAL",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": "database-steps-7-4ppvy/pg.relation/5.17000>database-steps-7-4ppvy/pg.relation/schema:app.s/5.17000"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "database-steps-7-4ppvy/pg.role/16390>database-steps-7-4ppvy/pg.acl-entry/relation:5.17000/16390/10"
    }
  ],
  "path": [
    {
      "kind": "MEMBERSHIP",
      "name": "pg.member",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16392"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m2"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "1a6af9ea-2849-4cae-8ca4-27e4e1d1ed3f"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "pg.membership",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m2"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m2"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "3b6d6318-3b21-4743-80a1-d015e4df378d"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "pg.granted-role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m2"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "d9c9e694-be61-42fe-972a-955777cb8129"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "pg.role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "adf76999-638b-40e3-9194-fa5599876a19"
    },
    {
      "kind": "IDENTITY_SWITCH",
      "name": "admin-self-grant",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "UNCERTAIN",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "adf76999-638b-40e3-9194-fa5599876a19"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "adf76999-638b-40e3-9194-fa5599876a19"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-grantee",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "132f7689-f605-49a7-8744-441d208d787d"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-entry",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "efd25429-11de-4e56-a395-173f6fd9ac57"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-on",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.relation",
        "nativeId": "5.17000"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "d4e97566-2f76-45fe-9779-7f6f3da6d236"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.relation",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.relation",
        "nativeId": "5.17000"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.relation",
        "nativeId": "schema:app.s/5.17000"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "03657c6e-7af9-4356-922c-44213c0973c1"
    }
  ],
  "residualConditions": [
    {
      "code": "subject-changes-its-memberships",
      "detail": "16390"
    }
  ],
  "directAccess": {
    "outcome": "DENIED",
    "currency": "UNCERTAIN",
    "definitive": false,
    "conditionalOn": [],
    "reasons": [
      {
        "code": "cross-consistency-scope",
        "detail": ""
      },
      {
        "code": "indirect-paths-not-modelled",
        "detail": ""
      },
      {
        "code": "role-change-available",
        "detail": "pg.role/16390"
      }
    ],
    "evaluator": "postgresql-privileges",
    "evaluatorVersion": "1",
    "contentDigest": "e32b8cc9e24f63f90a49bd49f801b18a9dd33bce0921f199ceb696150ef34f34"
  },
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.123531459Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "database-steps-7-4ppvy": "228eb6ceda421f5ba1ee2456c0b627b7"
    },
    "evaluator": "postgresql-privileges-potential",
    "evaluatorVersion": "1",
    "domain": {
      "access-hooks": "none",
      "server": "PostgreSQL 16 to 19, unmodified"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "ba6297bb509e90e671a79787e18ba695b9d8aff423c53b97e2601317d94e57b5",
    "semantic": "2f40bcf3e72064c6f545382e3996039ade0e91c6fbb13ff8ee139281727419e7",
    "content": "4b08e51ab3f4335738c30c4b4bbd46e66732c9744ec84be92e8d234a985f5fd5",
    "context": "0760e04e1eb0aa6d7c7e1e20c0adbe6bd8961164aedbf64bdf5efa48a21ccb49"
  },
  "limits": [
    "layer L1 only: one privilege on one object, not whether the role can log in, connect or read any row",
    "USAGE on the schema and CONNECT on the database are separate questions: a privilege on a table alone does not make it readable",
    "row security is not evaluated",
    "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
    "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
    "system catalogs are not evaluated",
    "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary",
    "another role is looked at in one step only, which gives POTENTIAL: SET ROLE to a role that has the privilege, or the grant to itself of one that it administers; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const POTENTIAL_GROUPS_UNKNOWN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-227kz",
    "subject": {
      "kind": "user",
      "name": "carol"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "secrets",
      "subresource": null,
      "namespace": "a",
      "name": null,
      "url": null
    },
    "hypotheses": {
      "declaredGroups": null
    }
  },
  "layer": "L1",
  "outcome": "POTENTIAL",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.binding-subject/b1:1>cluster-steps-6-227kz/k8s.role-binding/b1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.binding-subject/b5:1>cluster-steps-6-227kz/k8s.role-binding/b5"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role-reference/namespace:a/k8s.role/pod-creator>cluster-steps-6-227kz/k8s.role/R-pod-creator"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role-reference/namespace:a/k8s.role/secret-reader>cluster-steps-6-227kz/k8s.role/R-secret-reader"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role/R-pod-creator>cluster-steps-6-227kz/k8s.policy-rule/R-pod-creator:1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role/R-secret-reader>cluster-steps-6-227kz/k8s.policy-rule/R-secret-reader:1"
    }
  ],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "k8s.binding-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "carol"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b5:1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "2af4c337-2c32-4802-9acb-856a0994f5ef"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b5:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b5"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "404334eb-2d7e-4992-bebe-4770f3da08a3"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-ref",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b5"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/pod-creator"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "e09fa560-12bb-4bf6-985d-c326c6f33a61"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-name",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/pod-creator"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-pod-creator"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "93f94e93-043f-4be1-8b79-7cd783e57072"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-pod-creator"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-pod-creator:1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "6a501910-77cf-45f7-8573-21cc686d4b1d"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.policy-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-pod-creator:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "ecf20a9d-2c8f-4672-bd20-a93a59e358b1"
    },
    {
      "kind": "IDENTITY_SWITCH",
      "name": "create-pod-as",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:reader"
      },
      "applicability": "UNCERTAIN",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "ecf20a9d-2c8f-4672-bd20-a93a59e358b1"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.binding-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b1:1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "d8a7757e-fae5-454d-ba5e-a60b2db78ecf"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b1:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "24dee965-f18a-4cf4-9cc8-8fbd28f8cc1c"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-ref",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/secret-reader"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "193f04c7-fb59-4c1a-8f11-339c4a38007d"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-name",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/secret-reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "b89f2953-0eb0-437b-8ca3-5a844682d866"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "5b49ed33-5c3d-4584-a06a-29e8e1c863cb"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.policy-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"secrets\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "9ae23643-18fa-44ca-93e9-5a7609e1f098"
    }
  ],
  "residualConditions": [
    {
      "code": "pod-admitted",
      "detail": "system:serviceaccount:a:reader"
    },
    {
      "code": "pod-runs",
      "detail": "system:serviceaccount:a:reader"
    },
    {
      "code": "service-account-exists",
      "detail": "system:serviceaccount:a:reader"
    }
  ],
  "directAccess": {
    "outcome": "UNKNOWN",
    "currency": null,
    "definitive": false,
    "conditionalOn": [],
    "reasons": [
      {
        "code": "user-groups-not-observed",
        "detail": ""
      }
    ],
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "contentDigest": "8c980cb7ae2378daa9397a625c728685fff4bbc528bbfce20485ffa2a40d4c58"
  },
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.362247884Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "cluster-steps-6-227kz": "fdc7c07001248215d73ed3c420a23f53"
    },
    "evaluator": "kubernetes-rbac-potential",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "69379aa09ca026b3d6210ef9ef3f677763ac93b444ae5f2ebc88719d1dc1a037",
    "semantic": "1b8b7317f3d27444fb455fe9410503db9c3a8e41659530992a95a0b88e12c58c",
    "content": "ec858e87a2cf3afc3eee62de758b1154a9094aa295f1f6e832b03f589c399f64",
    "context": "7be23481f150f1530305661bb2e4fa09c55eca32b4b2ac567a58c329147b0b3f"
  },
  "limits": [
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "the groups of a user are not observed; a declared group is a hypothesis of the query and not a fact",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary",
    "another identity is looked for in one step only, which gives POTENTIAL: running a pod as a ServiceAccount that has the access, or impersonating it; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const POTENTIAL_INHERIT_UNKNOWN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "postgresql-privileges",
    "source": "database-steps-7-4ppvy",
    "subject": {
      "kind": "role",
      "nativeId": "16393"
    },
    "request": {
      "privilege": "SELECT",
      "type": "pg.relation",
      "nativeId": "schema:app.s/5.17000"
    },
    "hypotheses": {}
  },
  "layer": "L1",
  "outcome": "POTENTIAL",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": "database-steps-7-4ppvy/pg.relation/5.17000>database-steps-7-4ppvy/pg.relation/schema:app.s/5.17000"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "database-steps-7-4ppvy/pg.role/16390>database-steps-7-4ppvy/pg.acl-entry/relation:5.17000/16390/10"
    }
  ],
  "path": [
    {
      "kind": "MEMBERSHIP",
      "name": "pg.member",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16393"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m3"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "4f70d967-077f-4ce8-b084-c4f12ec37f51"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "pg.membership",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m3"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m3"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "82357794-cd12-4d2a-94fa-b599e0999ce7"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "pg.granted-role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.membership",
        "nativeId": "m3"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "583681da-9167-40a3-856f-600886d999b0"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "pg.role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "adf76999-638b-40e3-9194-fa5599876a19"
    },
    {
      "kind": "IDENTITY_SWITCH",
      "name": "set-role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "UNCERTAIN",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "adf76999-638b-40e3-9194-fa5599876a19"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.role",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "adf76999-638b-40e3-9194-fa5599876a19"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-grantee",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "132f7689-f605-49a7-8744-441d208d787d"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-entry",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "efd25429-11de-4e56-a395-173f6fd9ac57"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-on",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.relation",
        "nativeId": "5.17000"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "d4e97566-2f76-45fe-9779-7f6f3da6d236"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.relation",
      "from": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.relation",
        "nativeId": "5.17000"
      },
      "to": {
        "source": "database-steps-7-4ppvy",
        "type": "pg.relation",
        "nativeId": "schema:app.s/5.17000"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "4a753b1b-936d-4654-9767-e2c1db1fca28",
      "observation": "03657c6e-7af9-4356-922c-44213c0973c1"
    }
  ],
  "residualConditions": [
    {
      "code": "session-runs-set-role",
      "detail": "16390"
    }
  ],
  "directAccess": {
    "outcome": "UNKNOWN",
    "currency": null,
    "definitive": false,
    "conditionalOn": [],
    "reasons": [
      {
        "code": "facts-not-readable",
        "detail": "pg.membership/m3"
      }
    ],
    "evaluator": "postgresql-privileges",
    "evaluatorVersion": "1",
    "contentDigest": "5000663d9aab5a9307e23ae809930a6503d72f27e72f08437dbf9e4da9216864"
  },
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.052355679Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "database-steps-7-4ppvy": "228eb6ceda421f5ba1ee2456c0b627b7"
    },
    "evaluator": "postgresql-privileges-potential",
    "evaluatorVersion": "1",
    "domain": {
      "access-hooks": "none",
      "server": "PostgreSQL 16 to 19, unmodified"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "d513f8b608f400020a90cfa6f5c33c30dcbf9003a86183e74cd02e3b4476465e",
    "semantic": "de3a97e03daed23840e666dc9a13605989fa4e80f0af70076bebb3e9090b9108",
    "content": "8f34d0efc40e0581258a733d32e5e6d7c2b287a85c5c487b71b6a15382de6022",
    "context": "e9d708627ce3788af5df5062ca7511a78fab563d14ef78fe448010ae34d23e51"
  },
  "limits": [
    "layer L1 only: one privilege on one object, not whether the role can log in, connect or read any row",
    "USAGE on the schema and CONNECT on the database are separate questions: a privilege on a table alone does not make it readable",
    "row security is not evaluated",
    "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
    "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
    "system catalogs are not evaluated",
    "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary",
    "another role is looked at in one step only, which gives POTENTIAL: SET ROLE to a role that has the privilege, or the grant to itself of one that it administers; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const POTENTIAL_UNDER_HYPOTHESIS: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-227kz",
    "subject": {
      "kind": "user",
      "name": "carol"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "secrets",
      "subresource": null,
      "namespace": "a",
      "name": null,
      "url": null
    },
    "hypotheses": {
      "declaredGroups": [
        "staff"
      ]
    }
  },
  "layer": "L1",
  "outcome": "POTENTIAL",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.binding-subject/b1:1>cluster-steps-6-227kz/k8s.role-binding/b1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.binding-subject/b5:1>cluster-steps-6-227kz/k8s.role-binding/b5"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role-reference/namespace:a/k8s.role/pod-creator>cluster-steps-6-227kz/k8s.role/R-pod-creator"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role-reference/namespace:a/k8s.role/secret-reader>cluster-steps-6-227kz/k8s.role/R-secret-reader"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role/R-pod-creator>cluster-steps-6-227kz/k8s.policy-rule/R-pod-creator:1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-steps-6-227kz/k8s.role/R-secret-reader>cluster-steps-6-227kz/k8s.policy-rule/R-secret-reader:1"
    }
  ],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "k8s.binding-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "carol"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b5:1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "2af4c337-2c32-4802-9acb-856a0994f5ef"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b5:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b5"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "404334eb-2d7e-4992-bebe-4770f3da08a3"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-ref",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b5"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/pod-creator"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "e09fa560-12bb-4bf6-985d-c326c6f33a61"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-name",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/pod-creator"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-pod-creator"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "93f94e93-043f-4be1-8b79-7cd783e57072"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-pod-creator"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-pod-creator:1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "6a501910-77cf-45f7-8573-21cc686d4b1d"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.policy-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-pod-creator:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "ecf20a9d-2c8f-4672-bd20-a93a59e358b1"
    },
    {
      "kind": "IDENTITY_SWITCH",
      "name": "create-pod-as",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:reader"
      },
      "applicability": "UNCERTAIN",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "ecf20a9d-2c8f-4672-bd20-a93a59e358b1"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.binding-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.user",
        "nativeId": "system:serviceaccount:a:reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b1:1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "d8a7757e-fae5-454d-ba5e-a60b2db78ecf"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-subject",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.binding-subject",
        "nativeId": "b1:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "24dee965-f18a-4cf4-9cc8-8fbd28f8cc1c"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-ref",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/secret-reader"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "193f04c7-fb59-4c1a-8f11-339c4a38007d"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-name",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/secret-reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "b89f2953-0eb0-437b-8ca3-5a844682d866"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "5b49ed33-5c3d-4584-a06a-29e8e1c863cb"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.policy-rule",
      "from": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "to": {
        "source": "cluster-steps-6-227kz",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"secrets\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "33e19433-c1ae-46f9-b657-4340d4e75626",
      "observation": "9ae23643-18fa-44ca-93e9-5a7609e1f098"
    }
  ],
  "residualConditions": [
    {
      "code": "pod-admitted",
      "detail": "system:serviceaccount:a:reader"
    },
    {
      "code": "pod-runs",
      "detail": "system:serviceaccount:a:reader"
    },
    {
      "code": "service-account-exists",
      "detail": "system:serviceaccount:a:reader"
    }
  ],
  "directAccess": {
    "outcome": "DENIED",
    "currency": "UNCERTAIN",
    "definitive": false,
    "conditionalOn": [
      "declared-groups"
    ],
    "reasons": [
      {
        "code": "assumption",
        "detail": "declared-groups"
      },
      {
        "code": "cross-consistency-scope",
        "detail": ""
      }
    ],
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "contentDigest": "a6acb2d1a3e03b808a4ebf26f317b5140f15e59b26acc715383310b04151517f"
  },
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.821793170Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "cluster-steps-6-227kz": "fdc7c07001248215d73ed3c420a23f53"
    },
    "evaluator": "kubernetes-rbac-potential",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {
      "declared-groups": "[\"staff\"]"
    }
  },
  "digests": {
    "question": "df19dde654da28d48414834d187a49411c76d9ce770b33460fdf82c4ac0b8f05",
    "semantic": "1b8b7317f3d27444fb455fe9410503db9c3a8e41659530992a95a0b88e12c58c",
    "content": "ec858e87a2cf3afc3eee62de758b1154a9094aa295f1f6e832b03f589c399f64",
    "context": "7bdbcf7da331b568ca4f07659d3292cb9f79ee43af6e9e6f23154eb57bac80ad"
  },
  "limits": [
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "the groups of a user are not observed; a declared group is a hypothesis of the query and not a fact",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary",
    "another identity is looked for in one step only, which gives POTENTIAL: running a pod as a ServiceAccount that has the access, or impersonating it; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const UNDECIDED_STEP_DENIED: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "postgresql-privileges",
    "source": "database-steps-7-4ppvy",
    "subject": {
      "kind": "role",
      "nativeId": "16395"
    },
    "request": {
      "privilege": "SELECT",
      "type": "pg.relation",
      "nativeId": "schema:app.s/5.17000"
    },
    "hypotheses": {}
  },
  "layer": "L1",
  "outcome": "DENIED",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": ""
    },
    {
      "code": "identity-switch-available",
      "detail": "pg.role/16390"
    },
    {
      "code": "indirect-paths-not-modelled",
      "detail": ""
    },
    {
      "code": "path-not-modelled",
      "detail": "createrole"
    },
    {
      "code": "path-not-modelled",
      "detail": "login-as-another-role"
    },
    {
      "code": "path-not-modelled",
      "detail": "more-than-one-step"
    },
    {
      "code": "path-not-modelled",
      "detail": "program-or-file-on-the-server"
    },
    {
      "code": "path-not-modelled",
      "detail": "security-definer-function"
    },
    {
      "code": "path-not-modelled",
      "detail": "setting-of-a-role-or-database"
    },
    {
      "code": "path-not-modelled",
      "detail": "view-of-another-role"
    },
    {
      "code": "step-not-decided",
      "detail": "set-role/16390/facts-not-readable"
    }
  ],
  "coverage": [
    {
      "source": "database-steps-7-4ppvy",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "pg.database",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "pg.membership",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "pg.role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "pg.granted-role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "pg.member",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "pg.owned-by",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "schema:app.s",
      "kind": "OBJECT",
      "type": "pg.acl-entry",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "schema:app.s",
      "kind": "OBJECT",
      "type": "pg.relation",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "schema:app.s",
      "kind": "RELATIONSHIP",
      "type": "pg.acl-grantee",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "schema:app.s",
      "kind": "RELATIONSHIP",
      "type": "pg.acl-on",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-steps-7-4ppvy",
      "partition": "schema:app.s",
      "kind": "RELATIONSHIP",
      "type": "pg.owned-by",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.426598360Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "database-steps-7-4ppvy": "228eb6ceda421f5ba1ee2456c0b627b7"
    },
    "evaluator": "postgresql-privileges-potential",
    "evaluatorVersion": "1",
    "domain": {
      "access-hooks": "none",
      "server": "PostgreSQL 16 to 19, unmodified"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "c0a6dbab0587ffcfe0ed2c7d7fb52e59472c6105d0c585b599a65c5c8c63d84c",
    "semantic": "70e45f2891e4771c7bc0f737469081cac80bbc08aefdced4c9fdd755bbcb8642",
    "content": "5eae96c8d72811e21f87c90118123fda58dd413966e80db938e9654e54c4522d",
    "context": "add247364d84367b9cce6f0a97a6a27ea63786aec6b659604bbe03d908326d42"
  },
  "limits": [
    "layer L1 only: one privilege on one object, not whether the role can log in, connect or read any row",
    "USAGE on the schema and CONNECT on the database are separate questions: a privilege on a table alone does not make it readable",
    "row security is not evaluated",
    "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
    "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
    "system catalogs are not evaluated",
    "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary",
    "another role is looked at in one step only, which gives POTENTIAL: SET ROLE to a role that has the privilege, or the grant to itself of one that it administers; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const UNDECIDED_STEP_UNKNOWN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-227kz",
    "subject": {
      "kind": "user",
      "name": "dave"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "secrets",
      "subresource": null,
      "namespace": "a",
      "name": null,
      "url": null
    },
    "hypotheses": {
      "declaredGroups": null
    }
  },
  "layer": "L1",
  "outcome": "UNKNOWN",
  "currency": null,
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "step-not-decided",
      "detail": "create-pod-as/system:serviceaccount:a:reader/user-groups-not-observed"
    },
    {
      "code": "step-not-decided",
      "detail": "impersonate-service-account/system:serviceaccount:a:reader/user-groups-not-observed"
    },
    {
      "code": "user-groups-not-observed",
      "detail": ""
    }
  ],
  "residualConditions": [
    {
      "code": "member-of",
      "detail": "ops"
    },
    {
      "code": "member-of",
      "detail": "system:masters"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.186631240Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "cluster-steps-6-227kz": "fdc7c07001248215d73ed3c420a23f53"
    },
    "evaluator": "kubernetes-rbac-potential",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "4fae225daa3b772d8d48d1d1cb0fe2886ebae6f6ba6d1b771d224d1126d1eac1",
    "semantic": "ad29cfc2019f1d8d84bc5c900ceda3b483fe2588920c6dd0dfec1ab8c8f5b2ec",
    "content": "6361018bb12c736f5473f73764ec9f618b2c2d974a21a99596da08c670d9c88c",
    "context": "3cb5fd55995d4dc4024c58d7727a62977ef8c84b9816595147730341cc00c064"
  },
  "limits": [
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "the groups of a user are not observed; a declared group is a hypothesis of the query and not a fact",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary",
    "another identity is looked for in one step only, which gives POTENTIAL: running a pod as a ServiceAccount that has the access, or impersonating it; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const NO_STEP_DENIED: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-1-92vbw",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:builder"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "secrets",
      "subresource": null,
      "namespace": "a",
      "name": null,
      "url": null
    },
    "hypotheses": {
      "declaredGroups": null
    }
  },
  "layer": "L1",
  "outcome": "DENIED",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": ""
    },
    {
      "code": "path-not-modelled",
      "detail": "account-or-namespace-not-observed"
    },
    {
      "code": "path-not-modelled",
      "detail": "bind"
    },
    {
      "code": "path-not-modelled",
      "detail": "change-of-a-workload"
    },
    {
      "code": "path-not-modelled",
      "detail": "client-certificate-for-another-identity"
    },
    {
      "code": "path-not-modelled",
      "detail": "constrained-impersonation"
    },
    {
      "code": "path-not-modelled",
      "detail": "creation-of-a-workload"
    },
    {
      "code": "path-not-modelled",
      "detail": "ephemeral-container-in-a-running-pod"
    },
    {
      "code": "path-not-modelled",
      "detail": "escalate"
    },
    {
      "code": "path-not-modelled",
      "detail": "exec-in-a-running-pod"
    },
    {
      "code": "path-not-modelled",
      "detail": "impersonation-of-a-user-or-group"
    },
    {
      "code": "path-not-modelled",
      "detail": "more-than-one-step"
    },
    {
      "code": "path-not-modelled",
      "detail": "node-proxy"
    },
    {
      "code": "path-not-modelled",
      "detail": "token-already-issued"
    },
    {
      "code": "path-not-modelled",
      "detail": "token-in-a-secret"
    },
    {
      "code": "path-not-modelled",
      "detail": "token-request"
    }
  ],
  "coverage": [
    {
      "source": "cluster-1-92vbw",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.binding-subject",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.cluster-role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.cluster-role-binding",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.policy-rule",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "k8s.has-rule",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "k8s.has-subject",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "namespace:a",
      "kind": "OBJECT",
      "type": "k8s.binding-subject",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "namespace:a",
      "kind": "OBJECT",
      "type": "k8s.policy-rule",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "namespace:a",
      "kind": "OBJECT",
      "type": "k8s.role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "namespace:a",
      "kind": "OBJECT",
      "type": "k8s.role-binding",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "namespace:a",
      "kind": "RELATIONSHIP",
      "type": "k8s.has-rule",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-92vbw",
      "partition": "namespace:a",
      "kind": "RELATIONSHIP",
      "type": "k8s.has-subject",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:11.244058939Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "cluster-1-92vbw": "889b794095e7255630a77f00b42b9745"
    },
    "evaluator": "kubernetes-rbac-potential",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "c70ec40ac6e725e2ef32db36b99a957cae3cb1a4f5c47a4ddb701ed01717c758",
    "semantic": "d82fb26d9a57ec19c459f17f56279826ba1cdd663d6ae3baea1b71d04b24e1bb",
    "content": "f7e32684c70e904564abf30ff1a78d9780590714b34e4c5b647ec643b4ded156",
    "context": "1158128f55593a096e31ea671a1737f77e5f76da7ce894ad9067b674b96cf108"
  },
  "limits": [
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "the groups of a user are not observed; a declared group is a hypothesis of the query and not a fact",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary",
    "another identity is looked for in one step only, which gives POTENTIAL: running a pod as a ServiceAccount that has the access, or impersonating it; other ways and longer chains are not evaluated, and a DENIED names them",
    "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
  ]
};

export const STEP_CAPABILITIES: AccessCapabilities = {
  "format": "access-capabilities/1",
  "questionFormat": "access-question/1",
  "evaluationFormat": "access-evaluation/1",
  "inverseQuestionFormat": "inverse-access-question/1",
  "inverseEvaluationFormat": "inverse-access-evaluation/1",
  "maxInverseCandidates": 1000,
  "maxInverseWork": 20000000,
  "maxWork": 20000000,
  "concurrentEvaluations": 1,
  "maxQuestionBytes": 65536,
  "domains": [
    {
      "domain": "kubernetes-rbac",
      "evaluator": "kubernetes-rbac-potential",
      "evaluatorVersion": "1",
      "inverseEvaluator": "kubernetes-rbac",
      "inverseEvaluatorVersion": "1",
      "layer": "L1",
      "questions": [
        "forward",
        "inverse"
      ],
      "outcomes": [
        "CONFIRMED",
        "DENIED",
        "POTENTIAL",
        "UNKNOWN"
      ],
      "inverseOutcomes": [
        "CONFIRMED",
        "DENIED",
        "UNKNOWN"
      ],
      "steps": [
        "create-pod-as",
        "impersonate-service-account"
      ],
      "subjects": {
        "kinds": [
          "user"
        ],
        "person": "not-supported"
      },
      "actions": {
        "resource": [
          "get",
          "list",
          "watch",
          "create",
          "update",
          "patch",
          "delete",
          "deletecollection"
        ],
        "url": [
          "get",
          "head",
          "post",
          "put",
          "patch",
          "delete",
          "options"
        ],
        "others": "accepted: the checks the API server makes beside a request, such as bind, and other HTTP methods"
      },
      "hypotheses": [
        "declaredGroups"
      ],
      "assumptions": {
        "authorizers": "Node,RBAC",
        "rbac-api": "rbac.authorization.k8s.io/v1",
        "service-accounts": "authenticated-by-their-own-tokens"
      },
      "unmodelledPaths": [
        "other-authorizers",
        "admission-control",
        "impersonation-of-a-user-or-group",
        "indirect-grants",
        "client-certificate-groups",
        "aggregated-api-servers"
      ],
      "limits": [
        "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
        "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
        "admission control and object validation are not evaluated: a granted request can still be refused",
        "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
        "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
        "the groups of a user are not observed; a declared group is a hypothesis of the query and not a fact",
        "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary",
        "another identity is looked for in one step only, which gives POTENTIAL: running a pod as a ServiceAccount that has the access, or impersonating it; other ways and longer chains are not evaluated, and a DENIED names them",
        "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
      ],
      "sources": [
        "cluster-1-92vbw",
        "cluster-big-2-hwz5",
        "cluster-steps-6-227kz"
      ]
    },
    {
      "domain": "postgresql-privileges",
      "evaluator": "postgresql-privileges-potential",
      "evaluatorVersion": "1",
      "inverseEvaluator": "postgresql-privileges",
      "inverseEvaluatorVersion": "1",
      "layer": "L1",
      "questions": [
        "forward",
        "inverse"
      ],
      "outcomes": [
        "CONFIRMED",
        "DENIED",
        "POTENTIAL",
        "UNKNOWN"
      ],
      "inverseOutcomes": [
        "CONFIRMED",
        "DENIED",
        "UNKNOWN"
      ],
      "steps": [
        "set-role",
        "admin-self-grant"
      ],
      "subjects": {
        "kinds": [
          "role"
        ],
        "person": "not-supported"
      },
      "actions": {
        "pg.role": [
          "MEMBER",
          "USAGE",
          "SET"
        ],
        "pg.database": [
          "CREATE",
          "CONNECT",
          "TEMPORARY"
        ],
        "pg.schema": [
          "CREATE",
          "USAGE"
        ],
        "pg.relation": [
          "SELECT",
          "INSERT",
          "UPDATE",
          "DELETE",
          "TRUNCATE",
          "REFERENCES",
          "TRIGGER",
          "MAINTAIN",
          "USAGE"
        ],
        "pg.column": [
          "SELECT",
          "INSERT",
          "UPDATE",
          "REFERENCES"
        ]
      },
      "hypotheses": [],
      "assumptions": {
        "access-hooks": "none",
        "server": "PostgreSQL 16 to 19, unmodified"
      },
      "unmodelledPaths": [
        "views",
        "security-definer-functions",
        "triggers",
        "row-security",
        "server-programs-and-files",
        "createrole"
      ],
      "limits": [
        "layer L1 only: one privilege on one object, not whether the role can log in, connect or read any row",
        "USAGE on the schema and CONNECT on the database are separate questions: a privilege on a table alone does not make it readable",
        "row security is not evaluated",
        "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
        "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
        "system catalogs are not evaluated",
        "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary",
        "another role is looked at in one step only, which gives POTENTIAL: SET ROLE to a role that has the privilege, or the grant to itself of one that it administers; other ways and longer chains are not evaluated, and a DENIED names them",
        "POTENTIAL says that the permissions allow the step, not that it was made or would succeed; whether the access exists already is in directAccess"
      ],
      "sources": [
        "database-4-c16x",
        "database-steps-7-4ppvy"
      ]
    },
    {
      "domain": "active-directory-membership",
      "evaluator": "active-directory-membership",
      "evaluatorVersion": "2",
      "inverseEvaluator": "active-directory-membership",
      "inverseEvaluatorVersion": "2",
      "layer": "L1",
      "questions": [
        "forward",
        "inverse"
      ],
      "outcomes": [
        "CONFIRMED",
        "DENIED",
        "UNKNOWN"
      ],
      "inverseOutcomes": [
        "CONFIRMED",
        "DENIED",
        "UNKNOWN"
      ],
      "steps": [],
      "subjects": {
        "kinds": [
          "account",
          "person"
        ],
        "person": "definitive-current-association-only",
        "accountTypes": [
          "ad.user",
          "ad.computer",
          "ad.group",
          "ad.foreign-security-principal",
          "ad.contact"
        ]
      },
      "actions": {
        "ad.group": [
          "member"
        ]
      },
      "hypotheses": [],
      "assumptions": {
        "member-lists": "proven readable by the connector, version 0.2.0 or later",
        "membership": "stored values of member and primaryGroupID"
      },
      "unmodelledPaths": [
        "other-domains",
        "sid-history",
        "computed-groups",
        "permissions-on-directory-objects"
      ],
      "limits": [
        "layer L1 only: the membership the directory stores, not the token of a logon and not access to anything",
        "one domain: members and groups of other domains, trusts and SID history are not evaluated",
        "what a connector before 0.2.0 read decides nothing: evidence-from-superseded-connector until a later one has completed a discovery",
        "a disabled account is still a member",
        "groups that nobody maintains, such as Authenticated Users, are not evaluated",
        "a person has an answer only through a trusted binding, and today only the synthetic laboratory has one: no real person can be asked about",
        "a question about a person is answered for the one associated account: another account of the same person that nothing links to them is not known"
      ],
      "sources": [
        "directory-5-25cqd",
        "directory-gone-9-2ccd4",
        "directory-old-8-8mmy4"
      ]
    }
  ]
};

export const STEP_WHO_KUBERNETES: InverseAccessEvaluation = {
  "format": "inverse-access-evaluation/1",
  "question": {
    "format": "inverse-access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-1-92vbw",
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "pods",
      "subresource": null,
      "namespace": "a",
      "name": null,
      "url": null
    }
  },
  "layer": "L1",
  "subjectSet": {
    "enumerable": false,
    "notice": "subject-set-not-enumerable",
    "reasons": [
      {
        "code": "user-groups-not-observed",
        "detail": ""
      }
    ]
  },
  "counts": {
    "candidates": 2,
    "CONFIRMED": 1,
    "POTENTIAL": 0,
    "UNKNOWN": 0,
    "DENIED": 1,
    "NOT_EVALUATED": 0
  },
  "deniedReasons": {
    "assumption": 1,
    "cross-consistency-scope": 1
  },
  "confirmed": [
    {
      "subject": {
        "source": "cluster-1-92vbw",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "askedAs": null,
      "notes": [],
      "currency": "UNCERTAIN",
      "definitive": false,
      "conditionalOn": [],
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "cluster-1-92vbw/k8s.binding-subject/B1:1>cluster-1-92vbw/k8s.role-binding/B1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "cluster-1-92vbw/k8s.role-reference/namespace:a/k8s.role/pod-reader>cluster-1-92vbw/k8s.role/R1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "cluster-1-92vbw/k8s.role/R1>cluster-1-92vbw/k8s.policy-rule/R1:1"
        }
      ],
      "residualConditions": []
    }
  ],
  "potential": [],
  "unknown": [],
  "notEvaluated": [],
  "provenance": {
    "evaluatedAt": "2026-12-23T21:50:19.581917383Z",
    "configurationDigest": "83d3f5f5607c88b576755a97058170ab",
    "epochs": {
      "cluster-1-92vbw": "889b794095e7255630a77f00b42b9745"
    },
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "a4e866ddc5481baacf00b3df4b68f3433043f1f7c32b18fe1974f2958deb09d6"
  },
  "limits": [
    "a list says nothing about a subject that is not in it: subjectSet says whether there can be one",
    "subjects are those the source names: a group is one subject, and no subject is matched to a person",
    "denied subjects are counted, not listed",
    "nothing is known about the subjects in notEvaluated: the work of one question is bounded",
    "POTENTIAL is not evaluated: that list is empty whatever a subject could give itself",
    "a subject that is counted as denied, or listed as unknown, can have a POTENTIAL answer to the forward question",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "the groups of a user are not observed; a declared group is a hypothesis of the query and not a fact",
    "impersonation, and what a grant allows to obtain indirectly, are not evaluated",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};
