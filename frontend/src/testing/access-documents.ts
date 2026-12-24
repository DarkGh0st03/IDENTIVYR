/*
 * Answers of the access API (M2-11, commit 576f7b3), copied unchanged from core-app's test resources (access-api).
 * REAL_* were recorded over HTTP from the integration test: real store, real evaluator, synthetic data.
 * BUILT_* were written by the same code from results built by hand, because no evaluator of the API gives a
 * POTENTIAL yet, and a contemporary outcome is rare. Each constant is typed with its model, so the compiler checks the
 * contract. Regenerate from the core's files; never edit by hand.
 */
import { AccessCapabilities, AccessEvaluation, AccessRefusal } from '../app/access/access.models';

export const REAL_CAPABILITIES: AccessCapabilities = {
  "format": "access-capabilities/1",
  "questionFormat": "access-question/1",
  "evaluationFormat": "access-evaluation/1",
  "concurrentEvaluations": 1,
  "maxQuestionBytes": 65536,
  "domains": [
    {
      "domain": "kubernetes-rbac",
      "evaluator": "kubernetes-rbac",
      "evaluatorVersion": "1",
      "layer": "L1",
      "questions": [
        "forward"
      ],
      "outcomes": [
        "CONFIRMED",
        "DENIED",
        "UNKNOWN"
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
        "impersonation",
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
        "impersonation, and what a grant allows to obtain indirectly, are not evaluated",
        "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
      ],
      "sources": [
        "cluster-1-eb1p",
        "cluster-big-2-60ase"
      ]
    },
    {
      "domain": "postgresql-privileges",
      "evaluator": "postgresql-privileges",
      "evaluatorVersion": "1",
      "layer": "L1",
      "questions": [
        "forward"
      ],
      "outcomes": [
        "CONFIRMED",
        "DENIED",
        "UNKNOWN"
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
        "the role is taken as it is, without SET ROLE; a DENIED says when a switch would lead to the privilege",
        "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
        "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
        "system catalogs are not evaluated",
        "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary"
      ],
      "sources": [
        "database-4-7xops"
      ]
    },
    {
      "domain": "active-directory-membership",
      "evaluator": "active-directory-membership",
      "evaluatorVersion": "2",
      "layer": "L1",
      "questions": [
        "forward"
      ],
      "outcomes": [
        "CONFIRMED",
        "DENIED",
        "UNKNOWN"
      ],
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
        "directory-5-25bwd",
        "directory-gone-7-8u8l5",
        "directory-old-6-54uqe"
      ]
    }
  ]
};

export const REAL_CONFIRMED: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-1-eb1p",
    "subject": {
      "kind": "user",
      "name": "alice"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "pods",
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
  "outcome": "CONFIRMED",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-1-eb1p/k8s.binding-subject/B1:1>cluster-1-eb1p/k8s.role-binding/B1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-1-eb1p/k8s.role-reference/namespace:a/k8s.role/pod-reader>cluster-1-eb1p/k8s.role/R1"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "cluster-1-eb1p/k8s.role/R1>cluster-1-eb1p/k8s.policy-rule/R1:1"
    }
  ],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "k8s.binding-subject",
      "from": {
        "source": "cluster-1-eb1p",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "to": {
        "source": "cluster-1-eb1p",
        "type": "k8s.binding-subject",
        "nativeId": "B1:1"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "c81e0ae7-02ff-42eb-b2b4-7796d996c4ad",
      "observation": "32ae4957-d764-41d4-b859-31f5680499e9"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-subject",
      "from": {
        "source": "cluster-1-eb1p",
        "type": "k8s.binding-subject",
        "nativeId": "B1:1"
      },
      "to": {
        "source": "cluster-1-eb1p",
        "type": "k8s.role-binding",
        "nativeId": "B1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "c81e0ae7-02ff-42eb-b2b4-7796d996c4ad",
      "observation": "18398fb7-d831-41d0-93b4-127df6d89d76"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-ref",
      "from": {
        "source": "cluster-1-eb1p",
        "type": "k8s.role-binding",
        "nativeId": "B1"
      },
      "to": {
        "source": "cluster-1-eb1p",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/pod-reader"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "c81e0ae7-02ff-42eb-b2b4-7796d996c4ad",
      "observation": "9aa7c076-17bf-426c-b867-167920efde55"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.role-name",
      "from": {
        "source": "cluster-1-eb1p",
        "type": "k8s.role-reference",
        "nativeId": "namespace:a/k8s.role/pod-reader"
      },
      "to": {
        "source": "cluster-1-eb1p",
        "type": "k8s.role",
        "nativeId": "R1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "c81e0ae7-02ff-42eb-b2b4-7796d996c4ad",
      "observation": "f186ae04-29ea-42c5-8056-1012f95f240f"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.has-rule",
      "from": {
        "source": "cluster-1-eb1p",
        "type": "k8s.role",
        "nativeId": "R1"
      },
      "to": {
        "source": "cluster-1-eb1p",
        "type": "k8s.policy-rule",
        "nativeId": "R1:1"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "c81e0ae7-02ff-42eb-b2b4-7796d996c4ad",
      "observation": "625ce9ea-4761-40c3-a9ca-7b777728d140"
    },
    {
      "kind": "DECLARATION",
      "name": "k8s.policy-rule",
      "from": {
        "source": "cluster-1-eb1p",
        "type": "k8s.policy-rule",
        "nativeId": "R1:1"
      },
      "to": {
        "source": "cluster-1-eb1p",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "c81e0ae7-02ff-42eb-b2b4-7796d996c4ad",
      "observation": "94bb8b7e-7d96-4e6c-a795-2bc7eedbbdab"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T13:41:00.477761189Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "cluster-1-eb1p": "143c523ba257d6ac8eea67f658bfc9fe"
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
    "question": "7404d0d78e2ea828a60d88e40ed810ed7ec2149dd88a023a4cd01aa8f9119b77",
    "semantic": "81285f6a092292a081c0618c3ad823416eceaf98619611a85ca981d4f494db08",
    "content": "e7f7306914099713787e190b63629b091b2444cca8153ecf07a8ea1837f8fe37",
    "context": "03bc0d9feb814c45b678d9de03d9db816cf742bee1b9bea50618923fbb381ec2"
  },
  "limits": [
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

export const REAL_DENIED: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-1-eb1p",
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
    }
  ],
  "coverage": [
    {
      "source": "cluster-1-eb1p",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.binding-subject",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.cluster-role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.cluster-role-binding",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.policy-rule",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "k8s.has-rule",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "k8s.has-subject",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "namespace:a",
      "kind": "OBJECT",
      "type": "k8s.binding-subject",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "namespace:a",
      "kind": "OBJECT",
      "type": "k8s.policy-rule",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "namespace:a",
      "kind": "OBJECT",
      "type": "k8s.role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "namespace:a",
      "kind": "OBJECT",
      "type": "k8s.role-binding",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "namespace:a",
      "kind": "RELATIONSHIP",
      "type": "k8s.has-rule",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "cluster-1-eb1p",
      "partition": "namespace:a",
      "kind": "RELATIONSHIP",
      "type": "k8s.has-subject",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T13:41:00.626886296Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "cluster-1-eb1p": "143c523ba257d6ac8eea67f658bfc9fe"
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
    "question": "8e87452595cc9e09d6e38011d2b72fed9923cfdfc528d93b48a90a228f288332",
    "semantic": "710e578ffe5e9528003fa4d96b8ebffc2f522e783061b5e6685aa68a2461af1b",
    "content": "553efcc7c68595d195492508cbaef480449e9e8ee514999c96c68eaf792fd107",
    "context": "491b11dfd05047a6de4215675d92211127f95f8d505f90824dc8c444125f553f"
  },
  "limits": [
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

export const REAL_UNKNOWN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-1-eb1p",
    "subject": {
      "kind": "user",
      "name": "bob"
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
    "evaluatedAt": "2026-12-23T13:41:00.059949124Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "cluster-1-eb1p": "143c523ba257d6ac8eea67f658bfc9fe"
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
    "question": "c58f75faa2a4ae4677330470f1099d94b2114cd0290f84bf3fa009765cca0f22",
    "semantic": "90010a826054ba07df19b6fc56a931cf69ef4ce847e6ae6993c4fc8d810aba59",
    "content": "eae8ff59592f2cfa3d58949ed24fc406b6f031a3c82473e7d509a07c2a32e56f",
    "context": "8ed0710824330e1f543277b0768415bc1550a9b9b27570405fb6477147d4e2ad"
  },
  "limits": [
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

export const REAL_POSTGRESQL_CONFIRMED: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "postgresql-privileges",
    "source": "database-4-7xops",
    "subject": {
      "kind": "role",
      "nativeId": "16390"
    },
    "request": {
      "privilege": "SELECT",
      "type": "pg.relation",
      "nativeId": "schema:app.s/5.17000"
    },
    "hypotheses": {}
  },
  "layer": "L1",
  "outcome": "CONFIRMED",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "cross-consistency-scope",
      "detail": "database-4-7xops/pg.relation/5.17000>database-4-7xops/pg.relation/schema:app.s/5.17000"
    },
    {
      "code": "cross-consistency-scope",
      "detail": "database-4-7xops/pg.role/16390>database-4-7xops/pg.acl-entry/relation:5.17000/16390/10"
    }
  ],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "pg.role",
      "from": {
        "source": "database-4-7xops",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-4-7xops",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "bf30843a-1877-410c-b068-f260e845f282",
      "observation": "1b34b674-3610-454a-8120-cc7c7fb68a9d"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-grantee",
      "from": {
        "source": "database-4-7xops",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "to": {
        "source": "database-4-7xops",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "bf30843a-1877-410c-b068-f260e845f282",
      "observation": "01bd867f-b236-4488-a2a7-e2cea15b2ae8"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-entry",
      "from": {
        "source": "database-4-7xops",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "to": {
        "source": "database-4-7xops",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "bf30843a-1877-410c-b068-f260e845f282",
      "observation": "c72d4365-43ff-4474-a5af-75393b24836e"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.acl-on",
      "from": {
        "source": "database-4-7xops",
        "type": "pg.acl-entry",
        "nativeId": "relation:5.17000/16390/10"
      },
      "to": {
        "source": "database-4-7xops",
        "type": "pg.relation",
        "nativeId": "5.17000"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "bf30843a-1877-410c-b068-f260e845f282",
      "observation": "68e75b15-3806-4012-95dc-6ff594c9a23f"
    },
    {
      "kind": "DECLARATION",
      "name": "pg.relation",
      "from": {
        "source": "database-4-7xops",
        "type": "pg.relation",
        "nativeId": "5.17000"
      },
      "to": {
        "source": "database-4-7xops",
        "type": "pg.relation",
        "nativeId": "schema:app.s/5.17000"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "cross-consistency-scope"
      ],
      "run": "bf30843a-1877-410c-b068-f260e845f282",
      "observation": "d8003855-6a85-4d1f-ac8c-78a73ff2c462"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T13:41:00.412631759Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "database-4-7xops": "52452e089d21ed2788eda6d0e87ce5b2"
    },
    "evaluator": "postgresql-privileges",
    "evaluatorVersion": "1",
    "domain": {
      "access-hooks": "none",
      "server": "PostgreSQL 16 to 19, unmodified"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "ccb551766d7713b400ba65bc0668d3ff5d05d681a03b11b61f51a36e226359ea",
    "semantic": "bc55357848511373833b4659091c28d62eac65672a13ff2bea6656e288913d0a",
    "content": "45ac4406c84716d91148a483c0ed44ba5416aac80eb19527dca9cc4dfca50769",
    "context": "2cb42f7890c9e7a82ab235d87a0b3ff8c38959309610a54eec087718f960961d"
  },
  "limits": [
    "layer L1 only: one privilege on one object, not whether the role can log in, connect or read any row",
    "USAGE on the schema and CONNECT on the database are separate questions: a privilege on a table alone does not make it readable",
    "row security is not evaluated",
    "the role is taken as it is, without SET ROLE; a DENIED says when a switch would lead to the privilege",
    "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
    "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
    "system catalogs are not evaluated",
    "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary"
  ]
};

export const REAL_POSTGRESQL_DENIED: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "postgresql-privileges",
    "source": "database-4-7xops",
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
    }
  ],
  "coverage": [
    {
      "source": "database-4-7xops",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "pg.database",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "pg.membership",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "pg.role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "pg.granted-role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "pg.member",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "cluster",
      "kind": "RELATIONSHIP",
      "type": "pg.owned-by",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "schema:app.s",
      "kind": "OBJECT",
      "type": "pg.acl-entry",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "schema:app.s",
      "kind": "OBJECT",
      "type": "pg.relation",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "schema:app.s",
      "kind": "RELATIONSHIP",
      "type": "pg.acl-grantee",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "schema:app.s",
      "kind": "RELATIONSHIP",
      "type": "pg.acl-on",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "database-4-7xops",
      "partition": "schema:app.s",
      "kind": "RELATIONSHIP",
      "type": "pg.owned-by",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T13:41:00.685421918Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "database-4-7xops": "52452e089d21ed2788eda6d0e87ce5b2"
    },
    "evaluator": "postgresql-privileges",
    "evaluatorVersion": "1",
    "domain": {
      "access-hooks": "none",
      "server": "PostgreSQL 16 to 19, unmodified"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "fcd2cb4a0469b1799982f9bf20937c8ac919ea09d27d42442c4a0bdd6b964fbe",
    "semantic": "e6f6ea5df48acd1e965eed1588e6f58690d333e19aaa9f7fa5c405e4821819ce",
    "content": "850c84ccc217835f0ddc5b7d3601c97f20c48fcaced1166afc51335173b8adde",
    "context": "f608f80bb123d5f9127371186e17d868a4fe414c5e008e621b9871783bc0ddde"
  },
  "limits": [
    "layer L1 only: one privilege on one object, not whether the role can log in, connect or read any row",
    "USAGE on the schema and CONNECT on the database are separate questions: a privilege on a table alone does not make it readable",
    "row security is not evaluated",
    "the role is taken as it is, without SET ROLE; a DENIED says when a switch would lead to the privilege",
    "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
    "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
    "system catalogs are not evaluated",
    "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary"
  ]
};

export const REAL_POSTGRESQL_UNKNOWN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "postgresql-privileges",
    "source": "database-4-7xops",
    "subject": {
      "kind": "role",
      "nativeId": "16399"
    },
    "request": {
      "privilege": "SELECT",
      "type": "pg.relation",
      "nativeId": "schema:app.s/5.17000"
    },
    "hypotheses": {}
  },
  "layer": "L1",
  "outcome": "UNKNOWN",
  "currency": null,
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "subject-not-observed",
      "detail": "pg.role/16399"
    }
  ],
  "residualConditions": [],
  "provenance": {
    "evaluatedAt": "2026-12-23T13:41:00.263414524Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "database-4-7xops": "52452e089d21ed2788eda6d0e87ce5b2"
    },
    "evaluator": "postgresql-privileges",
    "evaluatorVersion": "1",
    "domain": {
      "access-hooks": "none",
      "server": "PostgreSQL 16 to 19, unmodified"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "a43f21b3ccbe2d0d627baa7df2714d896f08882d5aeeed9fef4ef1929d3d492e",
    "semantic": "5f8bc6de34e8f788d7fb918b9c370b3dc205d1d7ee955fc6a691463d2945d92f",
    "content": "df4046483b00995689ad85fa574c70389f079cfbc5982d510d5dfc73139799f4",
    "context": "50698877a6c671044c10529d38952ec4c37c28b0f93c6eddc4dda724708e2ce0"
  },
  "limits": [
    "layer L1 only: one privilege on one object, not whether the role can log in, connect or read any row",
    "USAGE on the schema and CONNECT on the database are separate questions: a privilege on a table alone does not make it readable",
    "row security is not evaluated",
    "the role is taken as it is, without SET ROLE; a DENIED says when a switch would lead to the privilege",
    "views, functions of another role and triggers are not evaluated, nor what a role may do on the machine of the server",
    "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known",
    "system catalogs are not evaluated",
    "roles are read apart from the objects of a database: no decided answer about a schema, relation or column is contemporary"
  ]
};

export const REAL_DIRECTORY_CONFIRMED: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "active-directory-membership",
    "source": "directory-5-25bwd",
    "subject": {
      "kind": "account",
      "type": "ad.user",
      "nativeId": "7e0d7f8a-5d96-324f-bcc8-40f31bce72b2"
    },
    "request": {
      "action": "member",
      "type": "ad.group",
      "nativeId": "50c9b5e7-cf3a-331e-a31c-43f9a14c781b"
    },
    "hypotheses": {}
  },
  "layer": "L1",
  "outcome": "CONFIRMED",
  "currency": "CONTEMPORARY",
  "definitive": true,
  "conditionalOn": [],
  "reasons": [],
  "path": [
    {
      "kind": "MEMBERSHIP",
      "name": "ad.member-of",
      "from": {
        "source": "directory-5-25bwd",
        "type": "ad.user",
        "nativeId": "7e0d7f8a-5d96-324f-bcc8-40f31bce72b2"
      },
      "to": {
        "source": "directory-5-25bwd",
        "type": "ad.group",
        "nativeId": "f894427c-c1c5-31f7-9da4-9605ef8b112f"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "b2c5653e-e0d1-4425-aaf4-616ba63d4e4d",
      "observation": "3c1c0361-b683-4005-9000-533d7282689e"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "ad.member-of",
      "from": {
        "source": "directory-5-25bwd",
        "type": "ad.group",
        "nativeId": "f894427c-c1c5-31f7-9da4-9605ef8b112f"
      },
      "to": {
        "source": "directory-5-25bwd",
        "type": "ad.group",
        "nativeId": "50c9b5e7-cf3a-331e-a31c-43f9a14c781b"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "b2c5653e-e0d1-4425-aaf4-616ba63d4e4d",
      "observation": "bc4eb678-75e0-4c53-9cb6-8a865a673694"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T13:41:00.146940689Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "directory-5-25bwd": "b2f66bbcba8c07282e5d7d621527feef"
    },
    "evaluator": "active-directory-membership",
    "evaluatorVersion": "2",
    "domain": {
      "member-lists": "proven readable by the connector, version 0.2.0 or later",
      "membership": "stored values of member and primaryGroupID"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "45b42810d1a18cd86d7a25e121d604ab2c1be3e557ddf08c331b265d603d0094",
    "semantic": "c1e32f5e20d9d786d453661079fcc617f7e8737fdcc07cf75956a7272d05cb4a",
    "content": "6ebbe16c3af96b4e3d89412cecbfd813424576954e5c85b2f60062ede1a21c9a",
    "context": "5b7dc9926686a2b334ea51dee14bc64d7337288ecaa4ca702b731de06550ed04"
  },
  "limits": [
    "layer L1 only: the membership the directory stores, not the token of a logon and not access to anything",
    "one domain: members and groups of other domains, trusts and SID history are not evaluated",
    "what a connector before 0.2.0 read decides nothing: evidence-from-superseded-connector until a later one has completed a discovery",
    "a disabled account is still a member",
    "groups that nobody maintains, such as Authenticated Users, are not evaluated",
    "a person has an answer only through a trusted binding, and today only the synthetic laboratory has one: no real person can be asked about",
    "a question about a person is answered for the one associated account: another account of the same person that nothing links to them is not known"
  ]
};

export const REAL_DIRECTORY_DENIED: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "active-directory-membership",
    "source": "directory-5-25bwd",
    "subject": {
      "kind": "account",
      "type": "ad.user",
      "nativeId": "9f9d51bc-70ef-31ca-9c14-f307980a29d8"
    },
    "request": {
      "action": "member",
      "type": "ad.group",
      "nativeId": "f894427c-c1c5-31f7-9da4-9605ef8b112f"
    },
    "hypotheses": {}
  },
  "layer": "L1",
  "outcome": "DENIED",
  "currency": "CONTEMPORARY",
  "definitive": true,
  "conditionalOn": [],
  "reasons": [],
  "coverage": [
    {
      "source": "directory-5-25bwd",
      "partition": "subtree:ou=corp",
      "kind": "OBJECT",
      "type": "ad.group",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "directory-5-25bwd",
      "partition": "subtree:ou=corp",
      "kind": "RELATIONSHIP",
      "type": "ad.member-of",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    },
    {
      "source": "directory-5-25bwd",
      "partition": "subtree:ou=corp",
      "kind": "RELATIONSHIP",
      "type": "ad.primary-group",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T13:41:00.208762306Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "directory-5-25bwd": "b2f66bbcba8c07282e5d7d621527feef"
    },
    "evaluator": "active-directory-membership",
    "evaluatorVersion": "2",
    "domain": {
      "member-lists": "proven readable by the connector, version 0.2.0 or later",
      "membership": "stored values of member and primaryGroupID"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "885c252de85930f1bc2ecaf0da2acbd5f143f526944691877df8c1956dab15f6",
    "semantic": "c28ab0c4a6ca58be6c09c30280dc3360d25f0d12ee705111740ffbfc772e5ecd",
    "content": "2e2f5360ff7e655a5136fd8a191d069bdde61b5bc75a3dac5094924c0510e2ca",
    "context": "9feffee375976787e495829bdee26dc9486519ff574b6f48663934138e5539aa"
  },
  "limits": [
    "layer L1 only: the membership the directory stores, not the token of a logon and not access to anything",
    "one domain: members and groups of other domains, trusts and SID history are not evaluated",
    "what a connector before 0.2.0 read decides nothing: evidence-from-superseded-connector until a later one has completed a discovery",
    "a disabled account is still a member",
    "groups that nobody maintains, such as Authenticated Users, are not evaluated",
    "a person has an answer only through a trusted binding, and today only the synthetic laboratory has one: no real person can be asked about",
    "a question about a person is answered for the one associated account: another account of the same person that nothing links to them is not known"
  ]
};

export const REAL_DIRECTORY_UNKNOWN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "active-directory-membership",
    "source": "directory-old-6-54uqe",
    "subject": {
      "kind": "account",
      "type": "ad.user",
      "nativeId": "9180b4da-3f0c-3e80-975f-ad685f7f134e"
    },
    "request": {
      "action": "member",
      "type": "ad.group",
      "nativeId": "f894427c-c1c5-31f7-9da4-9605ef8b112f"
    },
    "hypotheses": {}
  },
  "layer": "L1",
  "outcome": "UNKNOWN",
  "currency": null,
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "coverage-complete-not-eligible",
      "detail": "directory-old-6-54uqe/subtree:ou=corp/ad.group"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "directory-old-6-54uqe/subtree:ou=corp/ad.member-of"
    },
    {
      "code": "evidence-from-superseded-connector",
      "detail": "ad.primary-group/9180b4da-3f0c-3e80-975f-ad685f7f134e>88150d7d-1739-3010-ba62-22de68bfafb5"
    },
    {
      "code": "evidence-from-superseded-connector",
      "detail": "directory-old-6-54uqe/subtree:ou=corp/ad.group"
    },
    {
      "code": "evidence-from-superseded-connector",
      "detail": "directory-old-6-54uqe/subtree:ou=corp/ad.member-of"
    }
  ],
  "residualConditions": [],
  "provenance": {
    "evaluatedAt": "2026-12-23T13:41:00.556875193Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "directory-old-6-54uqe": "1d41e1cf6af17b75c18dc6d9c3c2ca98"
    },
    "evaluator": "active-directory-membership",
    "evaluatorVersion": "2",
    "domain": {
      "member-lists": "proven readable by the connector, version 0.2.0 or later",
      "membership": "stored values of member and primaryGroupID"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "c5f605a6349649d3cbec33d0e6143d829f1db45277d5b03cd1c4b319a61a8224",
    "semantic": "c5f92dd16995bb018335e982c3d3621d010e0f8283b7286fdad768f6bfdaa2a2",
    "content": "da5566f081ddcae4e3d980e79fc985061c86d7bfa94d2e8a9bce55b6379b59ff",
    "context": "7c612af23c6920e58c4a95c554b23199b1d2a557745437a21687d4678f4acfe3"
  },
  "limits": [
    "layer L1 only: the membership the directory stores, not the token of a logon and not access to anything",
    "one domain: members and groups of other domains, trusts and SID history are not evaluated",
    "what a connector before 0.2.0 read decides nothing: evidence-from-superseded-connector until a later one has completed a discovery",
    "a disabled account is still a member",
    "groups that nobody maintains, such as Authenticated Users, are not evaluated",
    "a person has an answer only through a trusted binding, and today only the synthetic laboratory has one: no real person can be asked about",
    "a question about a person is answered for the one associated account: another account of the same person that nothing links to them is not known"
  ]
};

export const REAL_DIRECTORY_PERSON_CONFIRMED: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "active-directory-membership",
    "source": "directory-5-25bwd",
    "subject": {
      "kind": "person",
      "identityId": "idv-identity:v1:nmshxv52vl5vstv5nb3xapdrotuitrop"
    },
    "request": {
      "action": "member",
      "type": "ad.group",
      "nativeId": "50c9b5e7-cf3a-331e-a31c-43f9a14c781b"
    },
    "hypotheses": {}
  },
  "association": {
    "identityId": "idv-identity:v1:nmshxv52vl5vstv5nb3xapdrotuitrop",
    "account": {
      "source": "directory-5-25bwd",
      "type": "ad.user",
      "nativeId": "7e0d7f8a-5d96-324f-bcc8-40f31bce72b2"
    },
    "outcome": "CONFIRMED",
    "currency": "CONTEMPORARY",
    "basis": [
      "employee-id-0"
    ],
    "qualifications": [
      "authoritative-source-identity-not-verified",
      "cross-source-evidence-not-simultaneous"
    ],
    "contextDigest": "d9a905da42911f7676b62e5a9d2539b4ab8d4ad591f49d11273d76bbc1259312"
  },
  "layer": "L1",
  "outcome": "CONFIRMED",
  "currency": "CONTEMPORARY",
  "definitive": true,
  "conditionalOn": [],
  "reasons": [],
  "path": [
    {
      "kind": "MEMBERSHIP",
      "name": "ad.member-of",
      "from": {
        "source": "directory-5-25bwd",
        "type": "ad.user",
        "nativeId": "7e0d7f8a-5d96-324f-bcc8-40f31bce72b2"
      },
      "to": {
        "source": "directory-5-25bwd",
        "type": "ad.group",
        "nativeId": "f894427c-c1c5-31f7-9da4-9605ef8b112f"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "b2c5653e-e0d1-4425-aaf4-616ba63d4e4d",
      "observation": "3c1c0361-b683-4005-9000-533d7282689e"
    },
    {
      "kind": "MEMBERSHIP",
      "name": "ad.member-of",
      "from": {
        "source": "directory-5-25bwd",
        "type": "ad.group",
        "nativeId": "f894427c-c1c5-31f7-9da4-9605ef8b112f"
      },
      "to": {
        "source": "directory-5-25bwd",
        "type": "ad.group",
        "nativeId": "50c9b5e7-cf3a-331e-a31c-43f9a14c781b"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "b2c5653e-e0d1-4425-aaf4-616ba63d4e4d",
      "observation": "bc4eb678-75e0-4c53-9cb6-8a865a673694"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T13:41:00.326256268Z",
    "configurationDigest": "70e4d19da47e8fdf4be4036805370e77",
    "epochs": {
      "directory-5-25bwd": "b2f66bbcba8c07282e5d7d621527feef"
    },
    "evaluator": "active-directory-membership",
    "evaluatorVersion": "2",
    "domain": {
      "member-lists": "proven readable by the connector, version 0.2.0 or later",
      "membership": "stored values of member and primaryGroupID"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "9fbda208d7001fec8d7087fbc93a8dd4d7021af40cd25043df837535dbd76775",
    "semantic": "c1e32f5e20d9d786d453661079fcc617f7e8737fdcc07cf75956a7272d05cb4a",
    "content": "6ebbe16c3af96b4e3d89412cecbfd813424576954e5c85b2f60062ede1a21c9a",
    "context": "9447354d00de1344b056f3141f7996f1e361e474339a806ac34e010e6f71413b"
  },
  "limits": [
    "layer L1 only: the membership the directory stores, not the token of a logon and not access to anything",
    "one domain: members and groups of other domains, trusts and SID history are not evaluated",
    "what a connector before 0.2.0 read decides nothing: evidence-from-superseded-connector until a later one has completed a discovery",
    "a disabled account is still a member",
    "groups that nobody maintains, such as Authenticated Users, are not evaluated",
    "a person has an answer only through a trusted binding, and today only the synthetic laboratory has one: no real person can be asked about",
    "a question about a person is answered for the one associated account: another account of the same person that nothing links to them is not known"
  ]
};

export const BUILT_CONFIRMED_CONTEMPORARY: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "k8s-a",
    "subject": {
      "kind": "user",
      "name": "alice"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "pods",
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
  "outcome": "CONFIRMED",
  "currency": "CONTEMPORARY",
  "definitive": true,
  "conditionalOn": [],
  "reasons": [],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "k8s.role-binding",
      "from": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "to": {
        "source": "k8s-a",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "c984efb9-68da-4d36-96fb-7226abad86cc",
      "observation": "7c40f12f-752b-4f66-a3b3-2d0cf940385c"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T10:00:00Z",
    "configurationDigest": "cfg",
    "epochs": {
      "k8s-a": "e1"
    },
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "241e63cc00af6f5bb0a8015b6fb9a0f093684b6969a0de7552e80313ed6d38af",
    "semantic": "080ffb41e51d9cdb6f5f71f6195c1f10afdcb60418de509753a28fc8af038474",
    "content": "0307632b421c2a5877c930cd2e59fd69fcf4263c263d3a9c4b7c23e4bea76aa5",
    "context": "2530b66ada36dc25f231643c3cb1016a77edf00d57a9ce939896ff429a966cbb"
  },
  "limits": [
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

export const BUILT_CONFIRMED_UNCERTAIN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "k8s-a",
    "subject": {
      "kind": "user",
      "name": "alice"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "pods",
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
  "outcome": "CONFIRMED",
  "currency": "UNCERTAIN",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [
    {
      "code": "evidence-stale",
      "detail": "k8s-a/k8s.user/alice>k8s-a/k8s.resource-request/[\"\",\"pods\",\"\",\"a\",\"\"]"
    }
  ],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "k8s.role-binding",
      "from": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "to": {
        "source": "k8s-a",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "evidence-stale"
      ],
      "run": "c984efb9-68da-4d36-96fb-7226abad86cc",
      "observation": "5a5df501-8a2e-4f2a-8cac-1d42ad87402e"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T10:00:00Z",
    "configurationDigest": "cfg",
    "epochs": {
      "k8s-a": "e1"
    },
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "241e63cc00af6f5bb0a8015b6fb9a0f093684b6969a0de7552e80313ed6d38af",
    "semantic": "3b7d986c7ec87d3faa00021f31b16e49dcf1d6b5f4da6203683fd29b2e4ca6e6",
    "content": "b4518232bb73316b225010b8913a48b14198d9f75993ae8e88b2409480632367",
    "context": "2530b66ada36dc25f231643c3cb1016a77edf00d57a9ce939896ff429a966cbb"
  },
  "limits": [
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

export const BUILT_DENIED_CONTEMPORARY: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "k8s-a",
    "subject": {
      "kind": "user",
      "name": "alice"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "pods",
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
  "currency": "CONTEMPORARY",
  "definitive": true,
  "conditionalOn": [],
  "reasons": [],
  "coverage": [
    {
      "source": "k8s-a",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.cluster-role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "FRESH"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T10:00:00Z",
    "configurationDigest": "cfg",
    "epochs": {
      "k8s-a": "e1"
    },
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "241e63cc00af6f5bb0a8015b6fb9a0f093684b6969a0de7552e80313ed6d38af",
    "semantic": "b2265af4a790717aa68b7f23a5f44073e7378e7c976e855a15b6333797788615",
    "content": "b9374c4614b9e53f5876cae87477db6651e5c20c72fe5db989a6a437b84099a8",
    "context": "2530b66ada36dc25f231643c3cb1016a77edf00d57a9ce939896ff429a966cbb"
  },
  "limits": [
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

export const BUILT_DENIED_UNCERTAIN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "k8s-a",
    "subject": {
      "kind": "user",
      "name": "alice"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "pods",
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
      "code": "coverage-not-fresh",
      "detail": "k8s-a/cluster/k8s.cluster-role"
    }
  ],
  "coverage": [
    {
      "source": "k8s-a",
      "partition": "cluster",
      "kind": "OBJECT",
      "type": "k8s.cluster-role",
      "latestResult": "COMPLETE_ELIGIBLE",
      "freshness": "STALE"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T10:00:00Z",
    "configurationDigest": "cfg",
    "epochs": {
      "k8s-a": "e1"
    },
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "241e63cc00af6f5bb0a8015b6fb9a0f093684b6969a0de7552e80313ed6d38af",
    "semantic": "e4347c5d533345f58c9564a7bfdf823f715f568d8bec4a44f90511a58d3f149c",
    "content": "9d78904b319c9bd52f8d6377431db1289851b804af0af4eb2d5ed796917fa900",
    "context": "2530b66ada36dc25f231643c3cb1016a77edf00d57a9ce939896ff429a966cbb"
  },
  "limits": [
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

export const BUILT_POTENTIAL_CONTEMPORARY: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "k8s-a",
    "subject": {
      "kind": "user",
      "name": "alice"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "pods",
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
  "currency": "CONTEMPORARY",
  "definitive": false,
  "conditionalOn": [],
  "reasons": [],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "k8s.role-binding",
      "from": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "to": {
        "source": "k8s-a",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "applicability": "CONTEMPORARY",
      "findings": [],
      "run": "a2b0cfae-96be-481b-bbaa-68df9675d0b7",
      "observation": "ef9a7dbc-c147-4c1d-8559-216b315ab99e"
    }
  ],
  "residualConditions": [
    {
      "code": "may-create",
      "detail": "pods"
    }
  ],
  "directAccess": {
    "outcome": "DENIED",
    "currency": "UNCERTAIN",
    "definitive": false,
    "conditionalOn": [],
    "reasons": [
      {
        "code": "coverage-not-fresh",
        "detail": "k8s-a/cluster/k8s.cluster-role"
      }
    ],
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "contentDigest": "a6421f1674abd2ff7803930506d194f3dcdcb2e3b37f905fc80115d2c6085fc4"
  },
  "provenance": {
    "evaluatedAt": "2026-12-23T10:00:00Z",
    "configurationDigest": "cfg",
    "epochs": {
      "k8s-a": "e1"
    },
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "241e63cc00af6f5bb0a8015b6fb9a0f093684b6969a0de7552e80313ed6d38af",
    "semantic": "a8aa464ce39cd5a82b801a70595232c8739da8f0f03083c976df963fb5e0e917",
    "content": "b5b08510cf2daf79c5752de6c10b372263205b1abc727f4ae233ae327e14e14d",
    "context": "2530b66ada36dc25f231643c3cb1016a77edf00d57a9ce939896ff429a966cbb"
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

export const BUILT_POTENTIAL_UNCERTAIN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "k8s-a",
    "subject": {
      "kind": "user",
      "name": "alice"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "pods",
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
      "code": "evidence-stale",
      "detail": "k8s-a/k8s.user/alice>k8s-a/k8s.resource-request/[\"\",\"pods\",\"\",\"a\",\"\"]"
    }
  ],
  "path": [
    {
      "kind": "DECLARATION",
      "name": "k8s.role-binding",
      "from": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "to": {
        "source": "k8s-a",
        "type": "k8s.resource-request",
        "nativeId": "[\"\",\"pods\",\"\",\"a\",\"\"]"
      },
      "applicability": "UNCERTAIN",
      "findings": [
        "evidence-stale"
      ],
      "run": "a2b0cfae-96be-481b-bbaa-68df9675d0b7",
      "observation": "374bc55c-c9a8-4a4b-a68c-7e4277ca05f0"
    }
  ],
  "residualConditions": [
    {
      "code": "may-create",
      "detail": "pods"
    }
  ],
  "directAccess": {
    "outcome": "DENIED",
    "currency": "UNCERTAIN",
    "definitive": false,
    "conditionalOn": [],
    "reasons": [
      {
        "code": "coverage-not-fresh",
        "detail": "k8s-a/cluster/k8s.cluster-role"
      }
    ],
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "contentDigest": "a6421f1674abd2ff7803930506d194f3dcdcb2e3b37f905fc80115d2c6085fc4"
  },
  "provenance": {
    "evaluatedAt": "2026-12-23T10:00:00Z",
    "configurationDigest": "cfg",
    "epochs": {
      "k8s-a": "e1"
    },
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "241e63cc00af6f5bb0a8015b6fb9a0f093684b6969a0de7552e80313ed6d38af",
    "semantic": "4d8cfc894d0c39bb726475d2aaa04c71e9e068191b2fb28e1c2dbc8f9a0adee9",
    "content": "ccb2d6730bdfa175c4196e82d5870c3f3fea011c3713c2cdb7d3b216aff29e92",
    "context": "2530b66ada36dc25f231643c3cb1016a77edf00d57a9ce939896ff429a966cbb"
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

export const BUILT_UNKNOWN: AccessEvaluation = {
  "format": "access-evaluation/1",
  "question": {
    "format": "access-question/1",
    "domain": "kubernetes-rbac",
    "source": "k8s-a",
    "subject": {
      "kind": "user",
      "name": "alice"
    },
    "request": {
      "verb": "get",
      "apiGroup": "",
      "resource": "pods",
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
      "code": "user-groups-not-observed",
      "detail": ""
    }
  ],
  "residualConditions": [
    {
      "code": "member-of",
      "detail": "ops"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T10:00:00Z",
    "configurationDigest": "cfg",
    "epochs": {
      "k8s-a": "e1"
    },
    "evaluator": "kubernetes-rbac",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "241e63cc00af6f5bb0a8015b6fb9a0f093684b6969a0de7552e80313ed6d38af",
    "semantic": "a23210bdfd743b6a0a8708d6017869cb6325c0afb42a46c41cd36afcb6ad17d5",
    "content": "127b1ee2b33ae172b0a56c81dad11a45c13323ad2417cdd97138938c85831918",
    "context": "2530b66ada36dc25f231643c3cb1016a77edf00d57a9ce939896ff429a966cbb"
  },
  "limits": [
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

export const REAL_REFUSALS: ReadonlyArray<{ code: string; status: number; retryAfter: string | null; body: AccessRefusal }> = [
  {
    "code": "evaluation-running",
    "status": 429,
    "retryAfter": "5",
    "body": {
      "format": "access-refusal/1",
      "code": "evaluation-running",
      "why": "the identities are being evaluated: ask again",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "invalid-question",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "invalid-question",
      "why": "a request has no wildcard, no control character and no text above 1024 characters",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "not-json",
    "status": 400,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "not-json",
      "why": "the body is one JSON object, without repeated fields",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "not-json-media-type",
    "status": 415,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "not-json-media-type",
      "why": "a question is sent as application/json",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "person-not-associated",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "person-not-associated",
      "why": "more than one account of the source may belong to the person: ask about each account",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "person-not-supported",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "person-not-supported",
      "why": "nothing observed links a person to a Kubernetes user name: ask about the user name",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "question-in-url",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "question-in-url",
      "why": "a question is in the body: the URL has no parameters",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "question-too-large",
    "status": 413,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "question-too-large",
      "why": "a question has at most 65536 bytes",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "source-not-configured",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "source-not-configured",
      "why": "the source is no longer configured: its data support no answer",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "source-not-loadable",
    "status": 503,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "source-not-loadable",
      "why": "the source could not be read: nothing is concluded",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "source-of-another-domain",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "source-of-another-domain",
      "why": "the source is read by a connector of another kind",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "too-many-items",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "too-many-items",
      "why": "the source exceeds a bound of one evaluation",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "unknown-domain",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "unknown-domain",
      "why": "a question names a domain of the capabilities",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "unknown-field",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "unknown-field",
      "why": "a question has only the fields domain, format, hypotheses, request, source, subject",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "unknown-format",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "unknown-format",
      "why": "the format of a question is access-question/1",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  {
    "code": "unknown-source",
    "status": 422,
    "retryAfter": null,
    "body": {
      "format": "access-refusal/1",
      "code": "unknown-source",
      "why": "no source with this key is configured or was read",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  }
];
