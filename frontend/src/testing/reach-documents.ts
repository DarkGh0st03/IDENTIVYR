/*
 * Answers of the access API about what an account reaches (FR-049, ADR-056 §12), copied unchanged. The REAL ones were recorded over
 * HTTP on f3fe5168 by a temporary integration test over the classes of AccessApiIT: a real store, the real evaluator and
 * synthetic data. REACH_CUT_SHORT and REACH_BUILT are core-app's own test resources: the same code with a smaller bound on the
 * work, and every part of the format written from the result model, not over HTTP. Each constant is typed with its model, so the
 * compiler checks the contract. Never edit by hand.
 */
import { AccessCapabilities, AccessRefusal, ReachEvaluation } from '../app/access/access.models';

/** What this core can be asked. */
export const REACH_CAPABILITIES: AccessCapabilities = {
  "format": "access-capabilities/1",
  "questionFormat": "access-question/1",
  "evaluationFormat": "access-evaluation/1",
  "inverseQuestionFormat": "inverse-access-question/1",
  "inverseEvaluationFormat": "inverse-access-evaluation/1",
  "maxInverseCandidates": 1000,
  "maxInverseWork": 20000000,
  "maxWork": 20000000,
  "reach": {
    "questionFormat": "access-reach-question/1",
    "evaluationFormat": "access-reach-evaluation/1",
    "domains": [
      "kubernetes-rbac"
    ],
    "maxLines": 1000,
    "maxValues": 20000,
    "maxNotEvaluated": 1000
  },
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
        "cluster-1-8kftd",
        "cluster-big-2-46n39",
        "cluster-steps-6-54tey"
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
        "database-4-1tnna",
        "database-steps-7-7p355"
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
        "directory-5-52rkd",
        "directory-gone-9-51wi7",
        "directory-old-8-1vt5g"
      ]
    },
    {
      "domain": "postgresql-rows",
      "evaluationFormat": "row-access-evaluation/1",
      "layers": [
        "L1",
        "L2",
        "L3"
      ],
      "evaluators": [
        {
          "layer": "L1",
          "evaluator": "postgresql-row-privileges",
          "evaluatorVersion": "2"
        },
        {
          "layer": "L2",
          "evaluator": "postgresql-row-security",
          "evaluatorVersion": "2"
        },
        {
          "layer": "L3",
          "evaluator": "postgresql-login",
          "evaluatorVersion": "2"
        }
      ],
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
        "pg.relation": [
          "READ_ROWS",
          "INSERT_ROWS",
          "UPDATE_ROWS",
          "DELETE_ROWS"
        ]
      },
      "hypotheses": [
        "login"
      ],
      "hypothesisValues": {
        "login": [
          "admitted-with-password",
          "admitted-without-password"
        ]
      },
      "assumptions": {
        "access-hooks": "none",
        "constraints-triggers-and-rules": "not considered",
        "login-event-triggers": "none",
        "role-and-database-settings": "none that takes an access away",
        "row-security-setting": "on",
        "server": "PostgreSQL 16 to 19, unmodified",
        "server-state": "accepts writes, not in recovery"
      },
      "unmodelledPaths": [
        "role-and-database-settings",
        "policy-expressions",
        "views",
        "security-definer-functions",
        "triggers",
        "server-programs-and-files",
        "createrole"
      ],
      "limits": [
        "the settings of a role or a database are not observed (ALTER ROLE ... SET role, default_transaction_read_only), nor whether the server is in recovery: where there is one of these, CONFIRMED can be wrong",
        "nothing observed says that a login succeeds: CONFIRMED rests on the assumption that the question makes about it, so it is never definitive; that no limit of connections above 0 is reached is part of the assumption",
        "a role that would be refused, but can switch to one that would not, gives UNKNOWN: its session could begin as the other. A DENIED still does not say that the data is out of reach: the reasons of the layers name the roles to take that are known, and an owner that can change row security",
        "a policy that applies gives UNKNOWN, whatever its expression is: no expression is observed or evaluated",
        "views, materialized views and foreign tables give UNKNOWN: their rows are, or can be, those of other relations",
        "privileges on single columns only give UNKNOWN: the columns of a relation are not observed",
        "the statements are the plainest: SELECT *, an INSERT or UPDATE of any column, an UPDATE or DELETE without WHERE or RETURNING, which would need SELECT as well",
        "constraints, triggers, rules and login event triggers are taken not to interfere",
        "a partition is judged by its own row security, not by that of its parent",
        "POTENTIAL is not evaluated, nor who can reach the rows",
        "PostgreSQL 16 to 19, unmodified: extensions that change the checks are not known; system catalogs are not evaluated"
      ],
      "sources": [
        "database-4-1tnna",
        "database-steps-7-7p355"
      ]
    }
  ]
};

/** Within one namespace, with nothing missing. */
export const REAL_REACH_COMPLETE: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-54tey",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:reader"
    },
    "within": "a"
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": true,
  "why": [],
  "counts": {
    "CONFIRMED": 2,
    "UNKNOWN": 0,
    "WITHOUT_EFFECT": 0,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {},
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b1:1>k8s.role-binding/b1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/secret-reader>k8s.role/R-secret-reader"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-secret-reader>k8s.policy-rule/R-secret-reader:1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "reader",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b1:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "roleName": "secret-reader",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "secrets"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    },
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b2:1>k8s.role-binding/b2"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/config-reader>k8s.role/R-config-reader"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-config-reader>k8s.policy-rule/R-config-reader:1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b2"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "reader",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b2:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-config-reader"
      },
      "roleName": "config-reader",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-config-reader:1"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "configmaps"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:10.041022546Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-steps-6-54tey": "155a679015f468706c70110a205eccce"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "f3fd28e6f17ceb1370cfec9cea19dcf0dad1c2cb0add0b72f2880b528a947422"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** The same account in every namespace that is read: other namespaces were not looked at. */
export const REAL_REACH_EVERY_NAMESPACE: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-54tey",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:reader"
    },
    "within": null
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": false,
  "why": [
    {
      "code": "only-configured-namespaces",
      "detail": ""
    }
  ],
  "counts": {
    "CONFIRMED": 2,
    "UNKNOWN": 0,
    "WITHOUT_EFFECT": 0,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {},
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b1:1>k8s.role-binding/b1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/secret-reader>k8s.role/R-secret-reader"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-secret-reader>k8s.policy-rule/R-secret-reader:1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "reader",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b1:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "roleName": "secret-reader",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "secrets"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    },
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b2:1>k8s.role-binding/b2"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/config-reader>k8s.role/R-config-reader"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-config-reader>k8s.policy-rule/R-config-reader:1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b2"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "reader",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b2:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-config-reader"
      },
      "roleName": "config-reader",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-config-reader:1"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "configmaps"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:10.235700702Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-steps-6-54tey": "155a679015f468706c70110a205eccce"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "be161fc4bb483d38a6f187fac19b81d950f6e9a00446d7d075d2feaee0633f8c"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** One part of the source was read only in part. */
export const REAL_REACH_COVERAGE: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-1-8kftd",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:viewer"
    },
    "within": "a"
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": false,
  "why": [
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/cluster/k8s.binding-subject"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/cluster/k8s.cluster-role"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/cluster/k8s.cluster-role-binding"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/cluster/k8s.has-rule"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/cluster/k8s.has-subject"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/cluster/k8s.policy-rule"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/namespace:a/k8s.binding-subject"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/namespace:a/k8s.has-rule"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/namespace:a/k8s.has-subject"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/namespace:a/k8s.policy-rule"
    },
    {
      "code": "coverage-complete-not-eligible",
      "detail": "cluster-1-8kftd/namespace:a/k8s.role"
    },
    {
      "code": "coverage-partial",
      "detail": "cluster-1-8kftd/namespace:a/k8s.role-binding"
    }
  ],
  "counts": {
    "CONFIRMED": 1,
    "UNKNOWN": 0,
    "WITHOUT_EFFECT": 0,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {},
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b1:1>k8s.role-binding/b1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/secret-reader>k8s.role/R-secret-reader"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-secret-reader>k8s.policy-rule/R-secret-reader:1"
        },
        {
          "code": "endpoint-not-contemporary",
          "detail": "k8s.binding-subject/b1:1>k8s.role-binding/b1"
        },
        {
          "code": "entry-partial",
          "detail": "k8s.role-binding/b1>k8s.role-reference/namespace:a/k8s.role/secret-reader"
        },
        {
          "code": "run-outcome-partial",
          "detail": "k8s.binding-subject/b1:1>k8s.role-binding/b1"
        },
        {
          "code": "run-outcome-partial",
          "detail": "k8s.policy-rule/R-secret-reader:1"
        },
        {
          "code": "run-outcome-partial",
          "detail": "k8s.role-binding/b1>k8s.role-reference/namespace:a/k8s.role/secret-reader"
        },
        {
          "code": "run-outcome-partial",
          "detail": "k8s.role-reference/namespace:a/k8s.role/secret-reader>k8s.role/R-secret-reader"
        },
        {
          "code": "run-outcome-partial",
          "detail": "k8s.role/R-secret-reader>k8s.policy-rule/R-secret-reader:1"
        },
        {
          "code": "run-outcome-partial",
          "detail": "k8s.user/system:serviceaccount:a:viewer>k8s.binding-subject/b1:1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-1-8kftd",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "viewer",
          "subject": {
            "source": "cluster-1-8kftd",
            "type": "k8s.binding-subject",
            "nativeId": "b1:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-1-8kftd",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "roleName": "secret-reader",
      "rule": {
        "source": "cluster-1-8kftd",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "secrets"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:12.503314310Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-1-8kftd": "7206b07e7e76f4ce35c5ce7fc6db3d0c"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "6c094b9b76d1b52f78a78224359146e20a96b9dd06a842d01b118d8e4cb11195"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** An empty list that is not complete: a binding names a role that was not found. */
export const REAL_REACH_ROLE_NOT_FOUND: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-54tey",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:lost"
    },
    "within": "a"
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": false,
  "why": [
    {
      "code": "role-not-found",
      "detail": "k8s.role-binding/b8"
    }
  ],
  "counts": {
    "CONFIRMED": 0,
    "UNKNOWN": 0,
    "WITHOUT_EFFECT": 0,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {},
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:10.417738169Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-steps-6-54tey": "155a679015f468706c70110a205eccce"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "fd5be8c2a9d798cbbe4e8c86eafd90c8dd34fe393337eb29ede892b402efc92c"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** An empty list with nothing missing. */
export const REAL_REACH_EMPTY: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-54tey",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:empty"
    },
    "within": "a"
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": true,
  "why": [],
  "counts": {
    "CONFIRMED": 0,
    "UNKNOWN": 0,
    "WITHOUT_EFFECT": 0,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {},
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:10.307109523Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-steps-6-54tey": "155a679015f468706c70110a205eccce"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "15ff215a473b38af581a6b35c6348208e14297e4029ef4a18f2578f5c4904fa6"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** An empty list that is not complete. */
export const REAL_REACH_EMPTY_INCOMPLETE: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-54tey",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:empty"
    },
    "within": null
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": false,
  "why": [
    {
      "code": "only-configured-namespaces",
      "detail": ""
    }
  ],
  "counts": {
    "CONFIRMED": 0,
    "UNKNOWN": 0,
    "WITHOUT_EFFECT": 0,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {},
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:10.361962185Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-steps-6-54tey": "155a679015f468706c70110a205eccce"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "708c7d38998b235037e7d54829face7b92c06cdd66f3de931f847dc924fd2cab"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** A name that nobody observed. The list is complete all the same. */
export const REAL_REACH_NOT_OBSERVED: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-54tey",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:nobody"
    },
    "within": "a"
  },
  "layer": "L1",
  "subjectObserved": false,
  "complete": true,
  "why": [],
  "counts": {
    "CONFIRMED": 0,
    "UNKNOWN": 0,
    "WITHOUT_EFFECT": 0,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {},
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:10.654530428Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-steps-6-54tey": "155a679015f468706c70110a205eccce"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "aadff122f81141b0b52a4c16cd2b00691ca04d32d361045ec2974e9b410b2562"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** A rule for everything through a RoleBinding, and two rules in the whole cluster. */
export const REAL_REACH_WILDCARD: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-54tey",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:admin"
    },
    "within": "a"
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": true,
  "why": [],
  "counts": {
    "CONFIRMED": 3,
    "UNKNOWN": 0,
    "WITHOUT_EFFECT": 1,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {
    "url-through-a-role-binding": 1
  },
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/cb1:1>k8s.cluster-role-binding/cb1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.cluster-role/C-view>k8s.policy-rule/C-view:1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/cluster/k8s.cluster-role/lister>k8s.cluster-role/C-view"
        }
      ],
      "namespace": null,
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.cluster-role-binding",
        "nativeId": "cb1"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "admin",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "cb1:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.cluster-role",
        "nativeId": "C-view"
      },
      "roleName": "lister",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "C-view:1"
      },
      "verbs": [
        "get",
        "list"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "pods",
        "nodes"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    },
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/cb1:1>k8s.cluster-role-binding/cb1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.cluster-role/C-view>k8s.policy-rule/C-view:2"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/cluster/k8s.cluster-role/lister>k8s.cluster-role/C-view"
        }
      ],
      "namespace": null,
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.cluster-role-binding",
        "nativeId": "cb1"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "admin",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "cb1:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.cluster-role",
        "nativeId": "C-view"
      },
      "roleName": "lister",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "C-view:2"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [],
      "resources": [],
      "names": [],
      "urls": [
        "/metrics",
        "/healthz*"
      ],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    },
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b9:1>k8s.role-binding/b9"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.cluster-role/C-all>k8s.policy-rule/C-all:1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/cluster/k8s.cluster-role/everything>k8s.cluster-role/C-all"
        },
        {
          "code": "resource-scope-not-observed",
          "detail": "k8s.policy-rule/C-all:1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b9"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "admin",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b9:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.cluster-role",
        "nativeId": "C-all"
      },
      "roleName": "everything",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "C-all:1"
      },
      "verbs": [
        "*"
      ],
      "apiGroups": [
        "*"
      ],
      "resources": [
        "*"
      ],
      "names": [],
      "urls": [],
      "notGranted": [
        {
          "reason": "resource-of-the-whole-cluster",
          "verbs": [
            "create",
            "delete",
            "deletecollection",
            "escalate",
            "get",
            "list",
            "patch",
            "update",
            "watch"
          ],
          "resources": [
            {
              "apiGroup": "*",
              "resource": "*"
            }
          ],
          "names": [],
          "urls": []
        }
      ],
      "undecided": [],
      "uncertain": [
        {
          "reason": "resource-scope-not-observed",
          "verbs": [
            "*"
          ],
          "resources": [
            {
              "apiGroup": "*",
              "resource": "*"
            }
          ],
          "names": [],
          "urls": []
        }
      ]
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:10.470880743Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-steps-6-54tey": "155a679015f468706c70110a205eccce"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "65dde7295dae64fd99cd4f5544bf505982386843a61cba541b1884fd584983cd"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** Rules with parts of each kind. */
export const REAL_REACH_PARTS: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-54tey",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:mixed"
    },
    "within": "a"
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": true,
  "why": [],
  "counts": {
    "CONFIRMED": 5,
    "UNKNOWN": 1,
    "WITHOUT_EFFECT": 1,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {
    "url-through-a-role-binding": 1
  },
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b10:1>k8s.role-binding/b10"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/mixed>k8s.role/R-mixed"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-mixed>k8s.policy-rule/R-mixed:1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b10"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "mixed",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b10:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-mixed"
      },
      "roleName": "mixed",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-mixed:1"
      },
      "verbs": [
        "create",
        "deletecollection",
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "configmaps"
      ],
      "names": [
        "settings"
      ],
      "urls": [],
      "notGranted": [
        {
          "reason": "collection-request-has-no-name",
          "verbs": [
            "deletecollection"
          ],
          "resources": [
            {
              "apiGroup": "",
              "resource": "configmaps"
            }
          ],
          "names": [
            "settings"
          ],
          "urls": []
        }
      ],
      "undecided": [
        {
          "reason": "name-not-known-when-authorized",
          "verbs": [
            "create"
          ],
          "resources": [
            {
              "apiGroup": "",
              "resource": "configmaps"
            }
          ],
          "names": [
            "settings"
          ],
          "urls": []
        }
      ],
      "uncertain": []
    },
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b10:1>k8s.role-binding/b10"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/mixed>k8s.role/R-mixed"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-mixed>k8s.policy-rule/R-mixed:2"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b10"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "mixed",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b10:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-mixed"
      },
      "roleName": "mixed",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-mixed:2"
      },
      "verbs": [
        "get",
        "list"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "nodes",
        "pods",
        "pods/log"
      ],
      "names": [],
      "urls": [],
      "notGranted": [
        {
          "reason": "not-a-request",
          "verbs": [
            "list"
          ],
          "resources": [
            {
              "apiGroup": "",
              "resource": "pods/log"
            }
          ],
          "names": [],
          "urls": []
        },
        {
          "reason": "resource-of-the-whole-cluster",
          "verbs": [
            "get",
            "list"
          ],
          "resources": [
            {
              "apiGroup": "",
              "resource": "nodes"
            }
          ],
          "names": [],
          "urls": []
        }
      ],
      "undecided": [],
      "uncertain": []
    },
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b10:1>k8s.role-binding/b10"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/mixed>k8s.role/R-mixed"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-mixed>k8s.policy-rule/R-mixed:3"
        },
        {
          "code": "resource-scope-not-observed",
          "detail": "k8s.policy-rule/R-mixed:3"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b10"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "mixed",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b10:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-mixed"
      },
      "roleName": "mixed",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-mixed:3"
      },
      "verbs": [
        "get",
        "list",
        "watch"
      ],
      "apiGroups": [
        "example.org"
      ],
      "resources": [
        "widgets"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": [
        {
          "reason": "resource-scope-not-observed",
          "verbs": [
            "get",
            "list",
            "watch"
          ],
          "resources": [
            {
              "apiGroup": "example.org",
              "resource": "widgets"
            }
          ],
          "names": [],
          "urls": []
        }
      ]
    },
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b10:1>k8s.role-binding/b10"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/mixed>k8s.role/R-mixed"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-mixed>k8s.policy-rule/R-mixed:4"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b10"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "mixed",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b10:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-mixed"
      },
      "roleName": "mixed",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-mixed:4"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "secrets"
      ],
      "names": [
        "",
        "tls"
      ],
      "urls": [],
      "notGranted": [],
      "undecided": [
        {
          "reason": "request-name-not-given",
          "verbs": [
            "get"
          ],
          "resources": [
            {
              "apiGroup": "",
              "resource": "secrets"
            }
          ],
          "names": [
            ""
          ],
          "urls": []
        }
      ],
      "uncertain": []
    },
    {
      "outcome": "UNKNOWN",
      "currency": null,
      "reasons": [
        {
          "code": "name-not-known-when-authorized",
          "detail": "k8s.policy-rule/R-mixed:6"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b10"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "mixed",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b10:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-mixed"
      },
      "roleName": "mixed",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-mixed:6"
      },
      "verbs": [
        "create"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "pods"
      ],
      "names": [
        "one"
      ],
      "urls": [],
      "notGranted": [],
      "undecided": [
        {
          "reason": "name-not-known-when-authorized",
          "verbs": [
            "create"
          ],
          "resources": [
            {
              "apiGroup": "",
              "resource": "pods"
            }
          ],
          "names": [
            "one"
          ],
          "urls": []
        }
      ],
      "uncertain": []
    },
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b10:1>k8s.role-binding/b10"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/mixed>k8s.role/R-mixed"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-mixed>k8s.policy-rule/R-mixed:7"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b10"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "mixed",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b10:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-mixed"
      },
      "roleName": "mixed",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-mixed:7"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        "apps"
      ],
      "resources": [
        "deployments"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:10.531673179Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-steps-6-54tey": "155a679015f468706c70110a205eccce"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "7a2991ce03af41dd632008ef99f4f4aea24092b85e8795195d98601cbb5af445"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** Two roles of one name: their rules cannot be determined. */
export const REAL_REACH_UNKNOWN: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-54tey",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:twin"
    },
    "within": "a"
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": true,
  "why": [],
  "counts": {
    "CONFIRMED": 1,
    "UNKNOWN": 2,
    "WITHOUT_EFFECT": 0,
    "NOT_EVALUATED": 0
  },
  "withoutEffectReasons": {},
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [],
    "count": []
  },
  "lines": [
    {
      "outcome": "UNKNOWN",
      "currency": null,
      "reasons": [
        {
          "code": "ambiguous-name",
          "detail": "k8s.role/R-twin-1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b11"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "twin",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b11:1"
          },
          "usable": false
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-twin-1"
      },
      "roleName": "twin",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-twin-1:1"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "secrets"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    },
    {
      "outcome": "UNKNOWN",
      "currency": null,
      "reasons": [
        {
          "code": "ambiguous-name",
          "detail": "k8s.role/R-twin-2"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b11"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "twin",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b11:1"
          },
          "usable": false
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-twin-2"
      },
      "roleName": "twin",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-twin-2:1"
      },
      "verbs": [
        "delete"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "secrets"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    },
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b12:1>k8s.role-binding/b12"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/config-reader>k8s.role/R-config-reader"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-config-reader>k8s.policy-rule/R-config-reader:1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role-binding",
        "nativeId": "b12"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "twin",
          "subject": {
            "source": "cluster-steps-6-54tey",
            "type": "k8s.binding-subject",
            "nativeId": "b12:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.role",
        "nativeId": "R-config-reader"
      },
      "roleName": "config-reader",
      "rule": {
        "source": "cluster-steps-6-54tey",
        "type": "k8s.policy-rule",
        "nativeId": "R-config-reader:1"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "configmaps"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-25T01:20:10.606559470Z",
    "configurationDigest": "0c52ca2d540b3c46ba24c53e5bebd8a3",
    "epochs": {
      "cluster-steps-6-54tey": "155a679015f468706c70110a205eccce"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "0a5798eb9a06889f40aa729ebb782d90d0381e8c0301602e320a28b833555b9a"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** The work ran out: bindings that were not examined, by name. */
export const REACH_CUT_SHORT: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "cluster-steps-6-2fggd",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:reader"
    },
    "within": null
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": false,
  "why": [
    {
      "code": "only-configured-namespaces",
      "detail": ""
    },
    {
      "code": "work-limit-reached",
      "detail": ""
    }
  ],
  "counts": {
    "CONFIRMED": 1,
    "UNKNOWN": 0,
    "WITHOUT_EFFECT": 0,
    "NOT_EVALUATED": 6
  },
  "withoutEffectReasons": {},
  "notEvaluated": {
    "onlyCounted": false,
    "bindings": [
      {
        "source": "cluster-steps-6-2fggd",
        "type": "k8s.role-binding",
        "nativeId": "b2"
      },
      {
        "source": "cluster-steps-6-2fggd",
        "type": "k8s.role-binding",
        "nativeId": "b3"
      },
      {
        "source": "cluster-steps-6-2fggd",
        "type": "k8s.role-binding",
        "nativeId": "b4"
      },
      {
        "source": "cluster-steps-6-2fggd",
        "type": "k8s.role-binding",
        "nativeId": "b5"
      },
      {
        "source": "cluster-steps-6-2fggd",
        "type": "k8s.role-binding",
        "nativeId": "b6"
      },
      {
        "source": "cluster-steps-6-2fggd",
        "type": "k8s.role-binding",
        "nativeId": "b7"
      }
    ],
    "count": [
      {
        "namespace": "a",
        "bindings": 6
      }
    ]
  },
  "lines": [
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.binding-subject/b1:1>k8s.role-binding/b1"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role-reference/namespace:a/k8s.role/secret-reader>k8s.role/R-secret-reader"
        },
        {
          "code": "cross-consistency-scope",
          "detail": "k8s.role/R-secret-reader>k8s.policy-rule/R-secret-reader:1"
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "cluster-steps-6-2fggd",
        "type": "k8s.role-binding",
        "nativeId": "b1"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "reader",
          "subject": {
            "source": "cluster-steps-6-2fggd",
            "type": "k8s.binding-subject",
            "nativeId": "b1:1"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "cluster-steps-6-2fggd",
        "type": "k8s.role",
        "nativeId": "R-secret-reader"
      },
      "roleName": "secret-reader",
      "rule": {
        "source": "cluster-steps-6-2fggd",
        "type": "k8s.policy-rule",
        "nativeId": "R-secret-reader:1"
      },
      "verbs": [
        "get"
      ],
      "apiGroups": [
        ""
      ],
      "resources": [
        "secrets"
      ],
      "names": [],
      "urls": [],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
    }
  ],
  "provenance": {
    "evaluatedAt": "2026-12-24T18:09:02.897288829Z",
    "configurationDigest": "12ba69e0e5b606a46dce19bb0bcc576c",
    "epochs": {
      "cluster-steps-6-2fggd": "56cd2eb2b1a2be37c3daa6da2ca2f46f"
    },
    "evaluator": "kubernetes-rbac-reach",
    "evaluatorVersion": "1",
    "domain": {
      "authorizers": "Node,RBAC",
      "rbac-api": "rbac.authorization.k8s.io/v1",
      "service-accounts": "authenticated-by-their-own-tokens"
    },
    "assumptions": {}
  },
  "digests": {
    "question": "09a730dfe0901c13e1e4e5aca17ef725e7f65548a759259f4bae1f3a37a15d61"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

/** Every part of the format, with bindings that are only counted. */
export const REACH_BUILT: ReachEvaluation = {
  "format": "access-reach-evaluation/1",
  "question": {
    "format": "access-reach-question/1",
    "domain": "kubernetes-rbac",
    "source": "k8s-a",
    "subject": {
      "kind": "user",
      "name": "system:serviceaccount:a:builder"
    },
    "within": null
  },
  "layer": "L1",
  "subjectObserved": true,
  "complete": false,
  "why": [
    {
      "code": "work-limit-reached",
      "detail": ""
    }
  ],
  "counts": {
    "CONFIRMED": 1,
    "UNKNOWN": 1,
    "WITHOUT_EFFECT": 3,
    "NOT_EVALUATED": 1502
  },
  "withoutEffectReasons": {
    "url-through-a-role-binding": 3
  },
  "notEvaluated": {
    "onlyCounted": true,
    "bindings": [],
    "count": [
      {
        "namespace": null,
        "bindings": 2
      },
      {
        "namespace": "a",
        "bindings": 1500
      }
    ]
  },
  "lines": [
    {
      "outcome": "CONFIRMED",
      "currency": "UNCERTAIN",
      "reasons": [
        {
          "code": "evidence-stale",
          "detail": ""
        }
      ],
      "namespace": "a",
      "binding": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "ways": [
        {
          "kind": "Group",
          "name": "system:serviceaccounts",
          "subject": {
            "source": "k8s-a",
            "type": "k8s.user",
            "nativeId": "alice"
          },
          "usable": true
        }
      ],
      "role": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "roleName": "reader",
      "rule": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "verbs": [
        "get",
        "bind"
      ],
      "apiGroups": [
        "",
        "apps"
      ],
      "resources": [
        "pods",
        "nodes"
      ],
      "names": [],
      "urls": [
        "/healthz"
      ],
      "notGranted": [
        {
          "reason": "resource-of-the-whole-cluster",
          "verbs": [
            "get"
          ],
          "resources": [
            {
              "apiGroup": "",
              "resource": "nodes"
            }
          ],
          "names": [],
          "urls": []
        }
      ],
      "undecided": [
        {
          "reason": "not-decided",
          "verbs": [
            "bind"
          ],
          "resources": [
            {
              "apiGroup": "apps",
              "resource": "pods"
            }
          ],
          "names": [
            "x"
          ],
          "urls": []
        }
      ],
      "uncertain": [
        {
          "reason": "not-observed",
          "verbs": [
            "get"
          ],
          "resources": [],
          "names": [],
          "urls": [
            "/healthz"
          ]
        }
      ]
    },
    {
      "outcome": "UNKNOWN",
      "currency": null,
      "reasons": [
        {
          "code": "not-observed",
          "detail": ""
        }
      ],
      "namespace": null,
      "binding": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "ways": [
        {
          "kind": "ServiceAccount",
          "name": "builder",
          "subject": {
            "source": "k8s-a",
            "type": "k8s.user",
            "nativeId": "alice"
          },
          "usable": false
        }
      ],
      "role": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "roleName": "reader",
      "rule": {
        "source": "k8s-a",
        "type": "k8s.user",
        "nativeId": "alice"
      },
      "verbs": [
        "get",
        "bind"
      ],
      "apiGroups": [
        "",
        "apps"
      ],
      "resources": [
        "pods",
        "nodes"
      ],
      "names": [],
      "urls": [
        "/healthz"
      ],
      "notGranted": [],
      "undecided": [],
      "uncertain": []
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
    "question": "6a4dc1820a4fee605dd21298f6fbff8c37503cef8d8dac4a539c5534f2a244f9"
  },
  "limits": [
    "direct access only: what the account could give itself is not followed, such as running a pod as another account, impersonating or granting itself a role; nor is any step to another system",
    "a rule says what can be asked for, not that there is anything: workloads, Secrets and what they contain are not observed",
    "rules are listed as they are written: which resources a * covers depends on what the cluster serves",
    "of a * among the verbs, the parts speak of the verbs of requests, and for roles of bind and escalate; what a rule for names leaves open for another verb, such as constrained impersonation for a collection, is not shown",
    "complete is about the evidence for direct grants within the boundary that was asked about, and about nothing else",
    "within keeps every binding of the whole cluster: if these alone are more than one answer may hold, there is no list",
    "layer L1 only: what the RBAC objects grant, not whether the subject can log in or reach the API server",
    "clusters whose authorizers are Node,RBAC: webhooks, ABAC and other authorizers are not evaluated",
    "admission control and object validation are not evaluated: a granted request can still be refused",
    "whether a resource that is not part of Kubernetes itself is namespaced is not known: an answer that depends on it says so",
    "a ServiceAccount is assumed to authenticate with its own tokens: a client certificate with its name can carry other groups",
    "roles, bindings, rules and subjects are read in separate lists: no decided answer is contemporary"
  ]
};

export const REAL_REACH_REFUSALS: Record<'lines' | 'values' | 'subject' | 'domain' | 'within', { status: number; body: AccessRefusal }> = {
  "lines": {
    "status": 422,
    "body": {
      "format": "access-refusal/1",
      "code": "reach-max-lines",
      "why": "the list is longer than one answer may be: ask within one namespace; if the bindings of the whole cluster alone are too many, there is no list",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  "values": {
    "status": 422,
    "body": {
      "format": "access-refusal/1",
      "code": "reach-max-values",
      "why": "the list is longer than one answer may be: ask within one namespace; if the bindings of the whole cluster alone are too many, there is no list",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  "subject": {
    "status": 422,
    "body": {
      "format": "access-refusal/1",
      "code": "subject-not-supported",
      "why": "only a ServiceAccount can be asked about: nobody observes the groups of another user, so what is missing from its list could not be told",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  "domain": {
    "status": 422,
    "body": {
      "format": "access-refusal/1",
      "code": "reach-not-supported",
      "why": "what a subject reaches is answered by the domains that the capabilities name for it",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  },
  "within": {
    "status": 422,
    "body": {
      "format": "access-refusal/1",
      "code": "invalid-question",
      "why": "within is the name of a namespace",
      "meaning": "no answer about access: this is neither DENIED nor UNKNOWN"
    }
  }
};
