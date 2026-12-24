/*
 * Answers of the inverse questions of the access API (M2-11, final format), copied unchanged from core-app's
 * test resources: recorded over HTTP from the integration test, with a real store, the real evaluators and synthetic data.
 * REAL_WHO_CUT_SHORT comes from the same code and database with a smaller bound on the work.
 * Each constant is typed with its model, so the compiler checks the contract. Never edit by hand.
 */
import { AccessCapabilities, InverseAccessEvaluation } from '../app/access/access.models';

export const INVERSE_CAPABILITIES: AccessCapabilities = {
  "format": "access-capabilities/1",
  "questionFormat": "access-question/1",
  "evaluationFormat": "access-evaluation/1",
  "inverseQuestionFormat": "inverse-access-question/1",
  "inverseEvaluationFormat": "inverse-access-evaluation/1",
  "maxInverseCandidates": 1000,
  "maxInverseWork": 20000000,
  "concurrentEvaluations": 1,
  "maxQuestionBytes": 65536,
  "domains": [
    {
      "domain": "kubernetes-rbac",
      "evaluator": "kubernetes-rbac",
      "evaluatorVersion": "1",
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
        "cluster-1-9sw50",
        "cluster-big-2-25nuc"
      ]
    },
    {
      "domain": "postgresql-privileges",
      "evaluator": "postgresql-privileges",
      "evaluatorVersion": "1",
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
        "database-4-1a8je"
      ]
    },
    {
      "domain": "active-directory-membership",
      "evaluator": "active-directory-membership",
      "evaluatorVersion": "2",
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
        "directory-5-83yup",
        "directory-gone-7-1owcj",
        "directory-old-6-6joci"
      ]
    }
  ]
};

export const REAL_WHO_KUBERNETES: InverseAccessEvaluation = {
  "format": "inverse-access-evaluation/1",
  "question": {
    "format": "inverse-access-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-1-9sw50",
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
        "source": "cluster-1-9sw50",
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
          "detail": "cluster-1-9sw50/k8s.binding-subject/B1:1>cluster-1-9sw50/k8s.role-binding/B1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "cluster-1-9sw50/k8s.role-reference/namespace:a/k8s.role/pod-reader>cluster-1-9sw50/k8s.role/R1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "cluster-1-9sw50/k8s.role/R1>cluster-1-9sw50/k8s.policy-rule/R1:1"
        }
      ],
      "residualConditions": []
    }
  ],
  "potential": [],
  "unknown": [],
  "notEvaluated": [],
  "provenance": {
    "evaluatedAt": "2026-12-23T18:03:39.047398985Z",
    "configurationDigest": "a33b11e59c4a45150a1444f70ccd0778",
    "epochs": {
      "cluster-1-9sw50": "f3ac7074c52fa8097f5574739b3fe0b4"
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
    "question": "9afc9b5b294b19d9c5138044bd4d4fb3e423f22d320a5cd78906fc15224c345f"
  },
  "limits": [
    "a list says nothing about a subject that is not in it: subjectSet says whether there can be one",
    "subjects are those the source names: a group is one subject, and no subject is matched to a person",
    "denied subjects are counted, not listed",
    "nothing is known about the subjects in notEvaluated: the work of one question is bounded",
    "POTENTIAL is not evaluated: that list is empty whatever a subject could give itself",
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

export const REAL_WHO_POSTGRESQL: InverseAccessEvaluation = {
  "format": "inverse-access-evaluation/1",
  "question": {
    "format": "inverse-access-question/1",
    "domain": "postgresql-privileges",
    "source": "database-4-1a8je",
    "request": {
      "privilege": "SELECT",
      "type": "pg.relation",
      "nativeId": "schema:app.s/5.17000"
    }
  },
  "layer": "L1",
  "subjectSet": {
    "enumerable": true,
    "notice": null,
    "reasons": []
  },
  "counts": {
    "candidates": 18,
    "CONFIRMED": 3,
    "POTENTIAL": 0,
    "UNKNOWN": 0,
    "DENIED": 15,
    "NOT_EVALUATED": 0
  },
  "deniedReasons": {
    "cross-consistency-scope": 15,
    "indirect-paths-not-modelled": 15
  },
  "confirmed": [
    {
      "subject": {
        "source": "database-4-1a8je",
        "type": "pg.role",
        "nativeId": "10"
      },
      "askedAs": null,
      "notes": [],
      "currency": "UNCERTAIN",
      "definitive": false,
      "conditionalOn": [],
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "database-4-1a8je/pg.relation/5.17000>database-4-1a8je/pg.relation/schema:app.s/5.17000"
        }
      ],
      "residualConditions": []
    },
    {
      "subject": {
        "source": "database-4-1a8je",
        "type": "pg.role",
        "nativeId": "16390"
      },
      "askedAs": null,
      "notes": [],
      "currency": "UNCERTAIN",
      "definitive": false,
      "conditionalOn": [],
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "database-4-1a8je/pg.relation/5.17000>database-4-1a8je/pg.relation/schema:app.s/5.17000"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "database-4-1a8je/pg.role/16390>database-4-1a8je/pg.acl-entry/relation:5.17000/16390/10"
        }
      ],
      "residualConditions": []
    },
    {
      "subject": {
        "source": "database-4-1a8je",
        "type": "pg.role",
        "nativeId": "6181"
      },
      "askedAs": null,
      "notes": [],
      "currency": "UNCERTAIN",
      "definitive": false,
      "conditionalOn": [],
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "database-4-1a8je/pg.relation/5.17000>database-4-1a8je/pg.relation/schema:app.s/5.17000"
        }
      ],
      "residualConditions": []
    }
  ],
  "potential": [],
  "unknown": [],
  "notEvaluated": [],
  "provenance": {
    "evaluatedAt": "2026-12-23T18:03:39.072241629Z",
    "configurationDigest": "a33b11e59c4a45150a1444f70ccd0778",
    "epochs": {
      "database-4-1a8je": "5e3c2e256b294779ea85ae5da7b2b4b6"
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
    "question": "855fdf76fd7cbf3c804e7f4397a7682c045ad3991f868dd724d17429d2ac8907"
  },
  "limits": [
    "a list says nothing about a subject that is not in it: subjectSet says whether there can be one",
    "subjects are those the source names: a group is one subject, and no subject is matched to a person",
    "denied subjects are counted, not listed",
    "nothing is known about the subjects in notEvaluated: the work of one question is bounded",
    "POTENTIAL is not evaluated: that list is empty whatever a subject could give itself",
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

export const REAL_WHO_DIRECTORY: InverseAccessEvaluation = {
  "format": "inverse-access-evaluation/1",
  "question": {
    "format": "inverse-access-question/1",
    "domain": "active-directory-membership",
    "source": "directory-5-83yup",
    "request": {
      "action": "member",
      "type": "ad.group",
      "nativeId": "50c9b5e7-cf3a-331e-a31c-43f9a14c781b"
    }
  },
  "layer": "L1",
  "subjectSet": {
    "enumerable": false,
    "notice": "subject-set-not-enumerable",
    "reasons": [
      {
        "code": "coverage-not-reported",
        "detail": "directory-5-83yup/subtree:ou=corp/ad.computer"
      },
      {
        "code": "primary-group-not-observed",
        "detail": "ad.user/unlisted"
      }
    ]
  },
  "counts": {
    "candidates": 6,
    "CONFIRMED": 2,
    "POTENTIAL": 0,
    "UNKNOWN": 0,
    "DENIED": 4,
    "NOT_EVALUATED": 0
  },
  "deniedReasons": {},
  "confirmed": [
    {
      "subject": {
        "source": "directory-5-83yup",
        "type": "ad.group",
        "nativeId": "f894427c-c1c5-31f7-9da4-9605ef8b112f"
      },
      "askedAs": null,
      "notes": [],
      "currency": "CONTEMPORARY",
      "definitive": true,
      "conditionalOn": [],
      "reasons": [],
      "residualConditions": []
    },
    {
      "subject": {
        "source": "directory-5-83yup",
        "type": "ad.user",
        "nativeId": "7e0d7f8a-5d96-324f-bcc8-40f31bce72b2"
      },
      "askedAs": null,
      "notes": [],
      "currency": "CONTEMPORARY",
      "definitive": true,
      "conditionalOn": [],
      "reasons": [],
      "residualConditions": []
    }
  ],
  "potential": [],
  "unknown": [],
  "notEvaluated": [],
  "provenance": {
    "evaluatedAt": "2026-12-23T18:03:39.092435291Z",
    "configurationDigest": "a33b11e59c4a45150a1444f70ccd0778",
    "epochs": {
      "directory-5-83yup": "413b2ceceb3ebae01e439a5888819214"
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
    "question": "73a852dfafd175473640e27aeb2142f9dfd595194225a3c65cf73d67c1bfef39"
  },
  "limits": [
    "a list says nothing about a subject that is not in it: subjectSet says whether there can be one",
    "subjects are those the source names: a group is one subject, and no subject is matched to a person",
    "denied subjects are counted, not listed",
    "nothing is known about the subjects in notEvaluated: the work of one question is bounded",
    "POTENTIAL is not evaluated: that list is empty whatever a subject could give itself",
    "layer L1 only: the membership the directory stores, not the token of a logon and not access to anything",
    "one domain: members and groups of other domains, trusts and SID history are not evaluated",
    "what a connector before 0.2.0 read decides nothing: evidence-from-superseded-connector until a later one has completed a discovery",
    "a disabled account is still a member",
    "groups that nobody maintains, such as Authenticated Users, are not evaluated",
    "a person has an answer only through a trusted binding, and today only the synthetic laboratory has one: no real person can be asked about",
    "a question about a person is answered for the one associated account: another account of the same person that nothing links to them is not known"
  ]
};

export const REAL_WHO_DIRECTORY_OLD: InverseAccessEvaluation = {
  "format": "inverse-access-evaluation/1",
  "question": {
    "format": "inverse-access-question/1",
    "domain": "active-directory-membership",
    "source": "directory-old-6-6joci",
    "request": {
      "action": "member",
      "type": "ad.group",
      "nativeId": "f894427c-c1c5-31f7-9da4-9605ef8b112f"
    }
  },
  "layer": "L1",
  "subjectSet": {
    "enumerable": false,
    "notice": "subject-set-not-enumerable",
    "reasons": [
      {
        "code": "coverage-complete-not-eligible",
        "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
      },
      {
        "code": "coverage-complete-not-eligible",
        "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
      },
      {
        "code": "coverage-complete-not-eligible",
        "detail": "directory-old-6-6joci/subtree:ou=corp/ad.user"
      },
      {
        "code": "coverage-not-reported",
        "detail": "directory-old-6-6joci/subtree:ou=corp/ad.computer"
      },
      {
        "code": "evidence-from-superseded-connector",
        "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
      },
      {
        "code": "evidence-from-superseded-connector",
        "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
      },
      {
        "code": "evidence-from-superseded-connector",
        "detail": "directory-old-6-6joci/subtree:ou=corp/ad.user"
      },
      {
        "code": "primary-group-not-observed",
        "detail": "ad.user/unlisted"
      }
    ]
  },
  "counts": {
    "candidates": 4,
    "CONFIRMED": 0,
    "POTENTIAL": 0,
    "UNKNOWN": 4,
    "DENIED": 0,
    "NOT_EVALUATED": 0
  },
  "deniedReasons": {},
  "confirmed": [],
  "potential": [],
  "unknown": [
    {
      "subject": {
        "source": "directory-old-6-6joci",
        "type": "ad.group",
        "nativeId": "50c9b5e7-cf3a-331e-a31c-43f9a14c781b"
      },
      "askedAs": null,
      "notes": [],
      "currency": null,
      "definitive": false,
      "conditionalOn": [],
      "reasons": [
        {
          "code": "coverage-complete-not-eligible",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
        },
        {
          "code": "coverage-complete-not-eligible",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
        },
        {
          "code": "evidence-from-superseded-connector",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
        },
        {
          "code": "evidence-from-superseded-connector",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
        }
      ],
      "residualConditions": []
    },
    {
      "subject": {
        "source": "directory-old-6-6joci",
        "type": "ad.group",
        "nativeId": "88150d7d-1739-3010-ba62-22de68bfafb5"
      },
      "askedAs": null,
      "notes": [],
      "currency": null,
      "definitive": false,
      "conditionalOn": [],
      "reasons": [
        {
          "code": "coverage-complete-not-eligible",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
        },
        {
          "code": "coverage-complete-not-eligible",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
        },
        {
          "code": "evidence-from-superseded-connector",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
        },
        {
          "code": "evidence-from-superseded-connector",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
        }
      ],
      "residualConditions": []
    },
    {
      "subject": {
        "source": "directory-old-6-6joci",
        "type": "ad.group",
        "nativeId": "f894427c-c1c5-31f7-9da4-9605ef8b112f"
      },
      "askedAs": null,
      "notes": [],
      "currency": null,
      "definitive": false,
      "conditionalOn": [],
      "reasons": [
        {
          "code": "coverage-complete-not-eligible",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
        },
        {
          "code": "coverage-complete-not-eligible",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
        },
        {
          "code": "evidence-from-superseded-connector",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
        },
        {
          "code": "evidence-from-superseded-connector",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
        }
      ],
      "residualConditions": []
    },
    {
      "subject": {
        "source": "directory-old-6-6joci",
        "type": "ad.user",
        "nativeId": "9180b4da-3f0c-3e80-975f-ad685f7f134e"
      },
      "askedAs": null,
      "notes": [],
      "currency": null,
      "definitive": false,
      "conditionalOn": [],
      "reasons": [
        {
          "code": "coverage-complete-not-eligible",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
        },
        {
          "code": "coverage-complete-not-eligible",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
        },
        {
          "code": "evidence-from-superseded-connector",
          "detail": "ad.primary-group/9180b4da-3f0c-3e80-975f-ad685f7f134e>88150d7d-1739-3010-ba62-22de68bfafb5"
        },
        {
          "code": "evidence-from-superseded-connector",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.group"
        },
        {
          "code": "evidence-from-superseded-connector",
          "detail": "directory-old-6-6joci/subtree:ou=corp/ad.member-of"
        }
      ],
      "residualConditions": []
    }
  ],
  "notEvaluated": [],
  "provenance": {
    "evaluatedAt": "2026-12-23T18:03:39.107533958Z",
    "configurationDigest": "a33b11e59c4a45150a1444f70ccd0778",
    "epochs": {
      "directory-old-6-6joci": "a8ca9b315634e9eb818de606ad0ca189"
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
    "question": "57513fec4dd787481718f6c4cb2505591dd928440844ed8be70c99ee3d9ed8c0"
  },
  "limits": [
    "a list says nothing about a subject that is not in it: subjectSet says whether there can be one",
    "subjects are those the source names: a group is one subject, and no subject is matched to a person",
    "denied subjects are counted, not listed",
    "nothing is known about the subjects in notEvaluated: the work of one question is bounded",
    "POTENTIAL is not evaluated: that list is empty whatever a subject could give itself",
    "layer L1 only: the membership the directory stores, not the token of a logon and not access to anything",
    "one domain: members and groups of other domains, trusts and SID history are not evaluated",
    "what a connector before 0.2.0 read decides nothing: evidence-from-superseded-connector until a later one has completed a discovery",
    "a disabled account is still a member",
    "groups that nobody maintains, such as Authenticated Users, are not evaluated",
    "a person has an answer only through a trusted binding, and today only the synthetic laboratory has one: no real person can be asked about",
    "a question about a person is answered for the one associated account: another account of the same person that nothing links to them is not known"
  ]
};

export const REAL_WHO_CUT_SHORT: InverseAccessEvaluation = {
  "format": "inverse-access-evaluation/1",
  "question": {
    "format": "inverse-access-question/1",
    "domain": "postgresql-privileges",
    "source": "database-4-1a8je",
    "request": {
      "privilege": "SELECT",
      "type": "pg.relation",
      "nativeId": "schema:app.s/5.17000"
    }
  },
  "layer": "L1",
  "subjectSet": {
    "enumerable": false,
    "notice": "subject-set-not-enumerable",
    "reasons": [
      {
        "code": "work-limit-reached",
        "detail": ""
      }
    ]
  },
  "counts": {
    "candidates": 18,
    "CONFIRMED": 1,
    "POTENTIAL": 0,
    "UNKNOWN": 0,
    "DENIED": 0,
    "NOT_EVALUATED": 17
  },
  "deniedReasons": {},
  "confirmed": [
    {
      "subject": {
        "source": "database-4-1a8je",
        "type": "pg.role",
        "nativeId": "10"
      },
      "askedAs": null,
      "notes": [],
      "currency": "UNCERTAIN",
      "definitive": false,
      "conditionalOn": [],
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "database-4-1a8je/pg.relation/5.17000>database-4-1a8je/pg.relation/schema:app.s/5.17000"
        }
      ],
      "residualConditions": []
    }
  ],
  "potential": [],
  "unknown": [],
  "notEvaluated": [
    {
      "source": "database-4-1a8je",
      "type": "pg.public",
      "nativeId": "PUBLIC"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "16390"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "16391"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "3373"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "3374"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "3375"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "3377"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "4200"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "4544"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "4550"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "4569"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "4570"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "4571"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "6171"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "6181"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "6182"
    },
    {
      "source": "database-4-1a8je",
      "type": "pg.role",
      "nativeId": "6304"
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-23T18:03:39.130886088Z",
    "configurationDigest": "a33b11e59c4a45150a1444f70ccd0778",
    "epochs": {
      "database-4-1a8je": "5e3c2e256b294779ea85ae5da7b2b4b6"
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
    "question": "855fdf76fd7cbf3c804e7f4397a7682c045ad3991f868dd724d17429d2ac8907"
  },
  "limits": [
    "a list says nothing about a subject that is not in it: subjectSet says whether there can be one",
    "subjects are those the source names: a group is one subject, and no subject is matched to a person",
    "denied subjects are counted, not listed",
    "nothing is known about the subjects in notEvaluated: the work of one question is bounded",
    "POTENTIAL is not evaluated: that list is empty whatever a subject could give itself",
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
