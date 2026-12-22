/*
 * API documents captured from the HR-AD laboratory (synthetic organization) on 2026-12-21 by the
 * console's own requests during the M1.5 end-to-end run. Values are unchanged; the inventory's
 * identities, principals and claimant groups are reduced to 4, 13 and 4 of the
 * 100, 178 and 4 reported, so its counts (which the API reports) exceed its arrays.
 * Each constant is typed with its model: the compiler rejects a field the model lacks, a missing
 * required field and an enum value outside the model's union, which makes the models a checked
 * contract with the core rather than a guess. Regenerate from a new capture; never edit by hand.
 */
import { AdminSession } from '../app/session.page';
import {
  IdentityDetailDocument,
  IdentityInventoryDocument,
  IdentitySummaryDocument,
  PrincipalDetailDocument,
  ProjectionSourceDocument,
  ProjectionSourcesDocument,
} from '../app/identity/identity.models';

export const LAB_SUMMARY: IdentitySummaryDocument = {
  "context": {
    "evaluatorVersion": "identity-correlation/2",
    "evaluatedAt": "2026-12-21T22:15:01.370800400Z",
    "projectionConfigurationDigest": "06aefcc518736eebe8c119726219cc9c",
    "epochs": {
      "corp-ad": "cbb76e3c24a007c8b99677e63ea1b887",
      "hr": "f75507a9d8a8cbceb59158f1b1bdacad"
    },
    "identityConfigurationDigest": "51963c4248f3c12fdb0322feb5d764782a4ec1c64b9552928baa6a6c862c5c6e",
    "authoritativeSource": "hr",
    "laboratory": true,
    "enabledRules": [
      "ad-employee-identifier"
    ],
    "rules": [
      {
        "id": "ad-employee-identifier",
        "trusted": true,
        "source": "corp-ad",
        "principalType": "ad.user",
        "attributes": [
          "employee_id",
          "employee_number"
        ],
        "authoritativeSource": "hr",
        "approval": "Technical Coordinator, M1.4c implementation authorization: synthetic laboratory only",
        "approvalScope": "synthetic-laboratory"
      }
    ],
    "evaluationContextDigest": "0db1e67b41bd5463d44539729d5f3fe3f47cfc1d3cf55c53dca3a5bd76e9a742"
  },
  "contentDigest": "f434167d1157c0aa691fae5302264dcde2125ca361b2fe394c2e37e9ada8bf97",
  "semanticDigest": "d485ffa6fe7e684133408217db3e1ceca3ea81508971f04a4bf1996a65381d82",
  "authoritativeSource": {
    "configured": true,
    "source": "hr",
    "health": "SUCCEEDING",
    "identityConfidence": "NOT_APPLICABLE",
    "incomplete": false
  },
  "sources": [
    {
      "source": "corp-ad",
      "connectorType": "active-directory",
      "evaluated": true,
      "reason": null,
      "objectsScanned": 183,
      "principals": 178,
      "references": 0,
      "anchors": 0
    },
    {
      "source": "hr",
      "connectorType": "hr-csv",
      "evaluated": true,
      "reason": null,
      "objectsScanned": 106,
      "principals": 0,
      "references": 0,
      "anchors": 100
    }
  ],
  "scan": {
    "objectsScanned": 289,
    "relationshipsScanned": 0,
    "anchors": 100,
    "principals": 178,
    "claims": 100
  },
  "limitations": [
    "usage-not-observed",
    "ownership-not-derived",
    "cross-source-evidence-not-simultaneous",
    "employee-number-reuse-not-detectable",
    "no-historical-reconstruction"
  ],
  "summary": {
    "identities": 100,
    "principals": 178,
    "references": 0,
    "claimantGroups": 4,
    "outcomeByCurrency": {
      "AMBIGUOUS": {
        "CONTEMPORARY": 7
      },
      "CONFIRMED": {
        "CONTEMPORARY": 92
      },
      "NOT_APPLICABLE": {
        "CONTEMPORARY": 64
      },
      "UNRESOLVED": {
        "CONTEMPORARY": 9
      },
      "UNSUPPORTED": {
        "CONTEMPORARY": 6
      }
    },
    "outcomeBySource": {
      "corp-ad": {
        "AMBIGUOUS": 7,
        "CONFIRMED": 92,
        "NOT_APPLICABLE": 64,
        "UNRESOLVED": 9,
        "UNSUPPORTED": 6
      }
    },
    "nativeKinds": {
      "AD_COMPUTER": 6,
      "AD_GROUP": 64,
      "AD_USER": 108
    },
    "operatorIndications": {
      "HUMAN_ASSOCIATED": 92,
      "NON_HUMAN_BY_NATIVE_TYPE": 6,
      "NOT_APPLICABLE": 64,
      "SERVICE_INDICATED": 2,
      "UNDETERMINED": 14
    },
    "definitiveCurrentAssociations": 92,
    "ownershipUndetermined": 178,
    "identityFindings": {
      "shared-identifier-conflict": 4
    }
  }
};

export const LAB_INVENTORY: IdentityInventoryDocument = {
  "context": {
    "evaluatorVersion": "identity-correlation/2",
    "evaluatedAt": "2026-12-21T22:14:58.290627100Z",
    "projectionConfigurationDigest": "06aefcc518736eebe8c119726219cc9c",
    "epochs": {
      "corp-ad": "cbb76e3c24a007c8b99677e63ea1b887",
      "hr": "f75507a9d8a8cbceb59158f1b1bdacad"
    },
    "identityConfigurationDigest": "51963c4248f3c12fdb0322feb5d764782a4ec1c64b9552928baa6a6c862c5c6e",
    "authoritativeSource": "hr",
    "laboratory": true,
    "enabledRules": [
      "ad-employee-identifier"
    ],
    "rules": [
      {
        "id": "ad-employee-identifier",
        "trusted": true,
        "source": "corp-ad",
        "principalType": "ad.user",
        "attributes": [
          "employee_id",
          "employee_number"
        ],
        "authoritativeSource": "hr",
        "approval": "Technical Coordinator, M1.4c implementation authorization: synthetic laboratory only",
        "approvalScope": "synthetic-laboratory"
      }
    ],
    "evaluationContextDigest": "0e74ddead8f6edfaf8875c704bcee3f6495515239f92dff2083c2744bbf468f7"
  },
  "contentDigest": "f434167d1157c0aa691fae5302264dcde2125ca361b2fe394c2e37e9ada8bf97",
  "semanticDigest": "d485ffa6fe7e684133408217db3e1ceca3ea81508971f04a4bf1996a65381d82",
  "authoritativeSource": {
    "configured": true,
    "source": "hr",
    "health": "SUCCEEDING",
    "identityConfidence": "NOT_APPLICABLE",
    "incomplete": false
  },
  "sources": [
    {
      "source": "corp-ad",
      "connectorType": "active-directory",
      "evaluated": true,
      "reason": null,
      "objectsScanned": 183,
      "principals": 178,
      "references": 0,
      "anchors": 0
    },
    {
      "source": "hr",
      "connectorType": "hr-csv",
      "evaluated": true,
      "reason": null,
      "objectsScanned": 106,
      "principals": 0,
      "references": 0,
      "anchors": 100
    }
  ],
  "scan": {
    "objectsScanned": 289,
    "relationshipsScanned": 0,
    "anchors": 100,
    "principals": 178,
    "claims": 100
  },
  "limitations": [
    "usage-not-observed",
    "ownership-not-derived",
    "cross-source-evidence-not-simultaneous",
    "employee-number-reuse-not-detectable",
    "no-historical-reconstruction"
  ],
  "summary": {
    "identities": 100,
    "principals": 178,
    "references": 0,
    "claimantGroups": 4,
    "outcomeByCurrency": {
      "AMBIGUOUS": {
        "CONTEMPORARY": 7
      },
      "CONFIRMED": {
        "CONTEMPORARY": 92
      },
      "NOT_APPLICABLE": {
        "CONTEMPORARY": 64
      },
      "UNRESOLVED": {
        "CONTEMPORARY": 9
      },
      "UNSUPPORTED": {
        "CONTEMPORARY": 6
      }
    },
    "outcomeBySource": {
      "corp-ad": {
        "AMBIGUOUS": 7,
        "CONFIRMED": 92,
        "NOT_APPLICABLE": 64,
        "UNRESOLVED": 9,
        "UNSUPPORTED": 6
      }
    },
    "nativeKinds": {
      "AD_COMPUTER": 6,
      "AD_GROUP": 64,
      "AD_USER": 108
    },
    "operatorIndications": {
      "HUMAN_ASSOCIATED": 92,
      "NON_HUMAN_BY_NATIVE_TYPE": 6,
      "NOT_APPLICABLE": 64,
      "SERVICE_INDICATED": 2,
      "UNDETERMINED": 14
    },
    "definitiveCurrentAssociations": 92,
    "ownershipUndetermined": 178,
    "identityFindings": {
      "shared-identifier-conflict": 4
    }
  },
  "identities": [
    {
      "identityId": "idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
      "anchor": {
        "source": "hr",
        "type": "hr.employee",
        "nativeId": "E000073"
      },
      "anchorEvidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
      },
      "employment": {
        "employment_status": "active",
        "hire_date": "2026-02-08"
      },
      "associations": [
        {
          "principal": {
            "source": "corp-ad",
            "type": "ad.user",
            "nativeId": "2cc51f6e-136b-4232-b1d4-91da481e2a65"
          },
          "outcome": "AMBIGUOUS",
          "currency": "CONTEMPORARY"
        },
        {
          "principal": {
            "source": "corp-ad",
            "type": "ad.user",
            "nativeId": "5e7040c8-e77a-45a8-bf46-2faee1bb6d49"
          },
          "outcome": "AMBIGUOUS",
          "currency": "CONTEMPORARY"
        }
      ],
      "findings": [
        "shared-identifier-conflict"
      ]
    },
    {
      "identityId": "idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet",
      "anchor": {
        "source": "hr",
        "type": "hr.employee",
        "nativeId": "E000019"
      },
      "anchorEvidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
      },
      "employment": {
        "employment_status": "active",
        "hire_date": "2026-03-08"
      },
      "associations": [
        {
          "principal": {
            "source": "corp-ad",
            "type": "ad.user",
            "nativeId": "2cc51f6e-136b-4232-b1d4-91da481e2a65"
          },
          "outcome": "AMBIGUOUS",
          "currency": "CONTEMPORARY"
        },
        {
          "principal": {
            "source": "corp-ad",
            "type": "ad.user",
            "nativeId": "5be5c95e-53a3-4357-879a-a99c2f31d0b5"
          },
          "outcome": "AMBIGUOUS",
          "currency": "CONTEMPORARY"
        }
      ],
      "findings": [
        "shared-identifier-conflict"
      ]
    },
    {
      "identityId": "idv-identity:v1:27zfn6jl6xzwfosp5cgqqwlns5n7munp",
      "anchor": {
        "source": "hr",
        "type": "hr.employee",
        "nativeId": "E000032"
      },
      "anchorEvidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
      },
      "employment": {
        "employment_status": "active",
        "hire_date": "2026-04-03"
      },
      "associations": [
        {
          "principal": {
            "source": "corp-ad",
            "type": "ad.user",
            "nativeId": "29f1f2c1-3298-45d7-8e50-c8a3f5c027bb"
          },
          "outcome": "CONFIRMED",
          "currency": "CONTEMPORARY"
        }
      ],
      "findings": []
    },
    {
      "identityId": "idv-identity:v1:52vp5x2v7qh2evq3z7tgb6kroni3dw3m",
      "anchor": {
        "source": "hr",
        "type": "hr.employee",
        "nativeId": "E000017"
      },
      "anchorEvidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
      },
      "employment": {
        "employment_status": "active",
        "hire_date": "2018-04-10"
      },
      "associations": [],
      "findings": []
    }
  ],
  "principals": [
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.computer",
        "nativeId": "0975d886-2dac-44b8-9654-40193c232de2"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_COMPUTER",
        "technicalClass": "WORKLOAD_TYPE",
        "operator": "NON_HUMAN_BY_NATIVE_TYPE",
        "basis": "NATIVE_TYPE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "UNSUPPORTED",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [],
        "identifierValues": [],
        "candidates": [],
        "unresolvedValues": [],
        "claimantGroups": [],
        "reasons": [
          "no-identifier-evidence"
        ],
        "qualifications": [],
        "anchorEvidence": null
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.group",
        "nativeId": "04298fb7-952f-4417-97f9-81cc3782ba28"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_GROUP",
        "technicalClass": "GROUP",
        "operator": "NOT_APPLICABLE",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "NOT_APPLICABLE",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [],
        "identifierValues": [],
        "candidates": [],
        "unresolvedValues": [],
        "claimantGroups": [],
        "reasons": [
          "not-associated-with-a-person"
        ],
        "qualifications": [],
        "anchorEvidence": null
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "07a9e4ae-91cf-48f9-9e4d-7186dd176ef1"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "UNRESOLVED",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [],
        "candidates": [],
        "unresolvedValues": [],
        "claimantGroups": [],
        "reasons": [
          "no-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": null
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "0baec1d0-3248-4fbe-99c5-4194b8120674"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "HUMAN_ASSOCIATED",
        "basis": "ASSOCIATION",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "CONFIRMED",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": true,
        "identityId": "idv-identity:v1:yeznxgv5k72v5l5nmmxxlyfzwphwtbsv",
        "anchor": {
          "source": "hr",
          "type": "hr.employee",
          "nativeId": "E000038"
        },
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000038"
        ],
        "candidates": [],
        "unresolvedValues": [],
        "claimantGroups": [],
        "reasons": [
          "trusted-binding"
        ],
        "qualifications": [
          "authoritative-source-identity-not-verified",
          "cross-source-evidence-not-simultaneous"
        ],
        "anchorEvidence": {
          "applicability": "CONTEMPORARY",
          "findings": [],
          "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
        }
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "29f1f2c1-3298-45d7-8e50-c8a3f5c027bb"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "HUMAN_ASSOCIATED",
        "basis": "ASSOCIATION",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "CONFIRMED",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": true,
        "identityId": "idv-identity:v1:27zfn6jl6xzwfosp5cgqqwlns5n7munp",
        "anchor": {
          "source": "hr",
          "type": "hr.employee",
          "nativeId": "E000032"
        },
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000032"
        ],
        "candidates": [],
        "unresolvedValues": [],
        "claimantGroups": [],
        "reasons": [
          "trusted-binding"
        ],
        "qualifications": [
          "authoritative-source-identity-not-verified",
          "cross-source-evidence-not-simultaneous"
        ],
        "anchorEvidence": {
          "applicability": "CONTEMPORARY",
          "findings": [],
          "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
        }
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "2b630c86-111d-4e0d-886e-282eb4672812"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000075"
        ],
        "candidates": [
          {
            "identityId": "idv-identity:v1:si3qmv5ti6yuq5yr47kxuj2j72ujsd4m",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000075"
            },
            "value": "E000075"
          }
        ],
        "unresolvedValues": [],
        "claimantGroups": [
          "corp-ad/idv-identity:v1:si3qmv5ti6yuq5yr47kxuj2j72ujsd4m"
        ],
        "reasons": [
          "shared-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": {
          "applicability": "CONTEMPORARY",
          "findings": [],
          "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
        }
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "2cc51f6e-136b-4232-b1d4-91da481e2a65"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000019",
          "E000073"
        ],
        "candidates": [
          {
            "identityId": "idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000019"
            },
            "value": "E000019"
          },
          {
            "identityId": "idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000073"
            },
            "value": "E000073"
          }
        ],
        "unresolvedValues": [],
        "claimantGroups": [
          "corp-ad/idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
          "corp-ad/idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet"
        ],
        "reasons": [
          "identifiers-disagree",
          "shared-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": null
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "59dedd12-3e5e-4088-92a4-8e2a6799a938"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000057"
        ],
        "candidates": [
          {
            "identityId": "idv-identity:v1:xvozzfwmzs3w3epits5h6yboeafkjczj",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000057"
            },
            "value": "E000057"
          }
        ],
        "unresolvedValues": [],
        "claimantGroups": [
          "corp-ad/idv-identity:v1:xvozzfwmzs3w3epits5h6yboeafkjczj"
        ],
        "reasons": [
          "shared-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": {
          "applicability": "CONTEMPORARY",
          "findings": [],
          "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
        }
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "5be5c95e-53a3-4357-879a-a99c2f31d0b5"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000019"
        ],
        "candidates": [
          {
            "identityId": "idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000019"
            },
            "value": "E000019"
          }
        ],
        "unresolvedValues": [],
        "claimantGroups": [
          "corp-ad/idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet"
        ],
        "reasons": [
          "shared-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": {
          "applicability": "CONTEMPORARY",
          "findings": [],
          "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
        }
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "5e7040c8-e77a-45a8-bf46-2faee1bb6d49"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000073"
        ],
        "candidates": [
          {
            "identityId": "idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000073"
            },
            "value": "E000073"
          }
        ],
        "unresolvedValues": [],
        "claimantGroups": [
          "corp-ad/idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc"
        ],
        "reasons": [
          "shared-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": {
          "applicability": "CONTEMPORARY",
          "findings": [],
          "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
        }
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "6089bce6-db30-40df-a8b2-b6a5cb7facfa"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000075"
        ],
        "candidates": [
          {
            "identityId": "idv-identity:v1:si3qmv5ti6yuq5yr47kxuj2j72ujsd4m",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000075"
            },
            "value": "E000075"
          }
        ],
        "unresolvedValues": [],
        "claimantGroups": [
          "corp-ad/idv-identity:v1:si3qmv5ti6yuq5yr47kxuj2j72ujsd4m"
        ],
        "reasons": [
          "shared-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": {
          "applicability": "CONTEMPORARY",
          "findings": [],
          "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
        }
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "9e098115-ba6b-4ba1-a5ad-7d94a1b94d45"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "SERVICE_INDICATED",
        "basis": "ATTRIBUTE_INDICATOR",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "UNRESOLVED",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [],
        "candidates": [],
        "unresolvedValues": [],
        "claimantGroups": [],
        "reasons": [
          "no-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": null
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "c2dfa83b-8275-4005-9433-fd0d5194f452"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000057"
        ],
        "candidates": [
          {
            "identityId": "idv-identity:v1:xvozzfwmzs3w3epits5h6yboeafkjczj",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000057"
            },
            "value": "E000057"
          }
        ],
        "unresolvedValues": [],
        "claimantGroups": [
          "corp-ad/idv-identity:v1:xvozzfwmzs3w3epits5h6yboeafkjczj"
        ],
        "reasons": [
          "shared-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": {
          "applicability": "CONTEMPORARY",
          "findings": [],
          "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
        }
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    }
  ],
  "references": [],
  "claimantGroups": [
    {
      "key": "corp-ad/idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
      "source": "corp-ad",
      "identityId": "idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
      "value": "E000073",
      "claimants": [
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "2cc51f6e-136b-4232-b1d4-91da481e2a65"
        },
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "5e7040c8-e77a-45a8-bf46-2faee1bb6d49"
        }
      ]
    },
    {
      "key": "corp-ad/idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet",
      "source": "corp-ad",
      "identityId": "idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet",
      "value": "E000019",
      "claimants": [
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "2cc51f6e-136b-4232-b1d4-91da481e2a65"
        },
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "5be5c95e-53a3-4357-879a-a99c2f31d0b5"
        }
      ]
    },
    {
      "key": "corp-ad/idv-identity:v1:si3qmv5ti6yuq5yr47kxuj2j72ujsd4m",
      "source": "corp-ad",
      "identityId": "idv-identity:v1:si3qmv5ti6yuq5yr47kxuj2j72ujsd4m",
      "value": "E000075",
      "claimants": [
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "2b630c86-111d-4e0d-886e-282eb4672812"
        },
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "6089bce6-db30-40df-a8b2-b6a5cb7facfa"
        }
      ]
    },
    {
      "key": "corp-ad/idv-identity:v1:xvozzfwmzs3w3epits5h6yboeafkjczj",
      "source": "corp-ad",
      "identityId": "idv-identity:v1:xvozzfwmzs3w3epits5h6yboeafkjczj",
      "value": "E000057",
      "claimants": [
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "59dedd12-3e5e-4088-92a4-8e2a6799a938"
        },
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "c2dfa83b-8275-4005-9433-fd0d5194f452"
        }
      ]
    }
  ]
};

export const LAB_IDENTITY_DETAIL: IdentityDetailDocument = {
  "context": {
    "evaluatorVersion": "identity-correlation/2",
    "evaluatedAt": "2026-12-21T22:15:55.997020700Z",
    "projectionConfigurationDigest": "06aefcc518736eebe8c119726219cc9c",
    "epochs": {
      "corp-ad": "cbb76e3c24a007c8b99677e63ea1b887",
      "hr": "f75507a9d8a8cbceb59158f1b1bdacad"
    },
    "identityConfigurationDigest": "51963c4248f3c12fdb0322feb5d764782a4ec1c64b9552928baa6a6c862c5c6e",
    "authoritativeSource": "hr",
    "laboratory": true,
    "enabledRules": [
      "ad-employee-identifier"
    ],
    "rules": [
      {
        "id": "ad-employee-identifier",
        "trusted": true,
        "source": "corp-ad",
        "principalType": "ad.user",
        "attributes": [
          "employee_id",
          "employee_number"
        ],
        "authoritativeSource": "hr",
        "approval": "Technical Coordinator, M1.4c implementation authorization: synthetic laboratory only",
        "approvalScope": "synthetic-laboratory"
      }
    ],
    "evaluationContextDigest": "4d7f140104aaed4d01009c2476bf35d0d46ef0e6013f60ea1fee33e87e7ae2af"
  },
  "identity": {
    "identityId": "idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
    "anchor": {
      "source": "hr",
      "type": "hr.employee",
      "nativeId": "E000073"
    },
    "anchorEvidence": {
      "applicability": "CONTEMPORARY",
      "findings": [],
      "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
    },
    "employment": {
      "employment_status": "active",
      "hire_date": "2026-02-08"
    },
    "associations": [
      {
        "principal": {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "2cc51f6e-136b-4232-b1d4-91da481e2a65"
        },
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY"
      },
      {
        "principal": {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "5e7040c8-e77a-45a8-bf46-2faee1bb6d49"
        },
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY"
      }
    ],
    "findings": [
      "shared-identifier-conflict"
    ]
  },
  "principals": [
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "2cc51f6e-136b-4232-b1d4-91da481e2a65"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000019",
          "E000073"
        ],
        "candidates": [
          {
            "identityId": "idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000019"
            },
            "value": "E000019"
          },
          {
            "identityId": "idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000073"
            },
            "value": "E000073"
          }
        ],
        "unresolvedValues": [],
        "claimantGroups": [
          "corp-ad/idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
          "corp-ad/idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet"
        ],
        "reasons": [
          "identifiers-disagree",
          "shared-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": null
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    },
    {
      "ref": {
        "source": "corp-ad",
        "type": "ad.user",
        "nativeId": "5e7040c8-e77a-45a8-bf46-2faee1bb6d49"
      },
      "entityKind": "PRINCIPAL",
      "classification": {
        "nativeKind": "AD_USER",
        "technicalClass": "ACCOUNT",
        "operator": "UNDETERMINED",
        "basis": "NONE",
        "currency": "CONTEMPORARY",
        "reasons": [
          "usage-not-observed"
        ]
      },
      "association": {
        "outcome": "AMBIGUOUS",
        "currency": "CONTEMPORARY",
        "definitiveCurrent": false,
        "identityId": null,
        "anchor": null,
        "basis": [
          "ad-employee-identifier"
        ],
        "identifierValues": [
          "E000073"
        ],
        "candidates": [
          {
            "identityId": "idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
            "anchor": {
              "source": "hr",
              "type": "hr.employee",
              "nativeId": "E000073"
            },
            "value": "E000073"
          }
        ],
        "unresolvedValues": [],
        "claimantGroups": [
          "corp-ad/idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc"
        ],
        "reasons": [
          "shared-identifier"
        ],
        "qualifications": [],
        "anchorEvidence": {
          "applicability": "CONTEMPORARY",
          "findings": [],
          "latestRun": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c"
        }
      },
      "ownership": {
        "state": "UNDETERMINED",
        "reasons": [
          "no-ownership-evidence-source"
        ]
      },
      "evidence": {
        "applicability": "CONTEMPORARY",
        "findings": [],
        "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
      }
    }
  ],
  "claimantGroups": [
    {
      "key": "corp-ad/idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
      "source": "corp-ad",
      "identityId": "idv-identity:v1:oynbinijtja3lqxzcgpqlng2f7myx6jc",
      "value": "E000073",
      "claimants": [
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "2cc51f6e-136b-4232-b1d4-91da481e2a65"
        },
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "5e7040c8-e77a-45a8-bf46-2faee1bb6d49"
        }
      ]
    },
    {
      "key": "corp-ad/idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet",
      "source": "corp-ad",
      "identityId": "idv-identity:v1:qugichscuamhdyfto54wv7hjhi5gdbet",
      "value": "E000019",
      "claimants": [
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "2cc51f6e-136b-4232-b1d4-91da481e2a65"
        },
        {
          "source": "corp-ad",
          "type": "ad.user",
          "nativeId": "5be5c95e-53a3-4357-879a-a99c2f31d0b5"
        }
      ]
    }
  ]
};

export const LAB_PRINCIPAL_DETAIL: PrincipalDetailDocument = {
  "context": {
    "evaluatorVersion": "identity-correlation/2",
    "evaluatedAt": "2026-12-21T22:15:42.887730400Z",
    "projectionConfigurationDigest": "06aefcc518736eebe8c119726219cc9c",
    "epochs": {
      "corp-ad": "cbb76e3c24a007c8b99677e63ea1b887",
      "hr": "f75507a9d8a8cbceb59158f1b1bdacad"
    },
    "identityConfigurationDigest": "51963c4248f3c12fdb0322feb5d764782a4ec1c64b9552928baa6a6c862c5c6e",
    "authoritativeSource": "hr",
    "laboratory": true,
    "enabledRules": [
      "ad-employee-identifier"
    ],
    "rules": [
      {
        "id": "ad-employee-identifier",
        "trusted": true,
        "source": "corp-ad",
        "principalType": "ad.user",
        "attributes": [
          "employee_id",
          "employee_number"
        ],
        "authoritativeSource": "hr",
        "approval": "Technical Coordinator, M1.4c implementation authorization: synthetic laboratory only",
        "approvalScope": "synthetic-laboratory"
      }
    ],
    "evaluationContextDigest": "d4ad0f6d4d2d8477528ccfbff2cf743d18fb5943dee61b0ba6b092308ed96d41"
  },
  "principal": {
    "ref": {
      "source": "corp-ad",
      "type": "ad.user",
      "nativeId": "9e098115-ba6b-4ba1-a5ad-7d94a1b94d45"
    },
    "entityKind": "PRINCIPAL",
    "classification": {
      "nativeKind": "AD_USER",
      "technicalClass": "ACCOUNT",
      "operator": "SERVICE_INDICATED",
      "basis": "ATTRIBUTE_INDICATOR",
      "currency": "CONTEMPORARY",
      "reasons": [
        "usage-not-observed"
      ]
    },
    "association": {
      "outcome": "UNRESOLVED",
      "currency": "CONTEMPORARY",
      "definitiveCurrent": false,
      "identityId": null,
      "anchor": null,
      "basis": [
        "ad-employee-identifier"
      ],
      "identifierValues": [],
      "candidates": [],
      "unresolvedValues": [],
      "claimantGroups": [],
      "reasons": [
        "no-identifier"
      ],
      "qualifications": [],
      "anchorEvidence": null
    },
    "ownership": {
      "state": "UNDETERMINED",
      "reasons": [
        "no-ownership-evidence-source"
      ]
    },
    "evidence": {
      "applicability": "CONTEMPORARY",
      "findings": [],
      "latestRun": "f3c6296f-3a0f-49f6-9a43-959003517909"
    }
  },
  "claimantGroups": []
};

export const LAB_SOURCES: ProjectionSourcesDocument = {
  "context": {
    "evaluatedAt": "2026-12-21T22:15:03.387678100Z",
    "configurationDigest": "06aefcc518736eebe8c119726219cc9c",
    "epochs": {
      "hr": "f75507a9d8a8cbceb59158f1b1bdacad",
      "corp-ad": "cbb76e3c24a007c8b99677e63ea1b887"
    }
  },
  "sources": [
    {
      "source": "corp-ad",
      "configured": true,
      "connectorInstance": "corp-ad-dc1",
      "connectorType": "active-directory",
      "configuredBoundary": [
        {
          "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
          "kind": "object",
          "type": "ad.computer",
          "legacy": false
        },
        {
          "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
          "kind": "object",
          "type": "ad.group",
          "legacy": false
        },
        {
          "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
          "kind": "object",
          "type": "ad.organizational-unit",
          "legacy": false
        },
        {
          "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
          "kind": "object",
          "type": "ad.user",
          "legacy": false
        },
        {
          "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
          "kind": "relationship",
          "type": "ad.member-of",
          "legacy": false
        },
        {
          "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
          "kind": "relationship",
          "type": "ad.primary-group",
          "legacy": false
        }
      ],
      "configuredIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
      "boundIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
      "health": "SUCCEEDING",
      "healthFindings": [],
      "identityConfidence": "CONFIRMED",
      "identityFindings": [],
      "latestIdentityConfirmation": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "freshness": {
        "state": "FRESH",
        "anchor": "2026-12-21T21:59:48.106149Z",
        "intervalEnd": "2026-12-21T21:59:50.383688Z",
        "age": "PT15M15.2815291S",
        "threshold": "PT6H"
      },
      "latestAttempt": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "latestClosedAttempt": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "latestPublished": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "latestComplete": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "openRun": null,
      "unsuccessfulSinceLatestPublished": [],
      "unsuccessfulSinceLatestPublishedCount": 0,
      "runHistoryTruncated": false,
      "limitations": [
        "bracketed-is-not-atomic",
        "incremental-deletions-invisible"
      ],
      "epoch": "cbb76e3c24a007c8b99677e63ea1b887"
    },
    {
      "source": "hr",
      "configured": true,
      "connectorInstance": "hr-csv-1",
      "connectorType": "hr-csv",
      "configuredBoundary": [
        {
          "partition": "source",
          "kind": "object",
          "type": "hr.employee",
          "legacy": false
        },
        {
          "partition": "source",
          "kind": "object",
          "type": "hr.org-unit",
          "legacy": false
        },
        {
          "partition": "source",
          "kind": "relationship",
          "type": "hr.headed-by",
          "legacy": false
        },
        {
          "partition": "source",
          "kind": "relationship",
          "type": "hr.member-of",
          "legacy": false
        },
        {
          "partition": "source",
          "kind": "relationship",
          "type": "hr.part-of",
          "legacy": false
        },
        {
          "partition": "source",
          "kind": "relationship",
          "type": "hr.reports-to",
          "legacy": false
        }
      ],
      "configuredIdentity": null,
      "boundIdentity": null,
      "health": "SUCCEEDING",
      "healthFindings": [],
      "identityConfidence": "NOT_APPLICABLE",
      "identityFindings": [
        {
          "code": "identity-not-required",
          "run": null,
          "detail": null
        }
      ],
      "latestIdentityConfirmation": null,
      "freshness": {
        "state": "FRESH",
        "anchor": "2026-12-21T21:59:36.945975Z",
        "intervalEnd": "2026-12-21T21:59:37.410176Z",
        "age": "PT15M26.4417031S",
        "threshold": "PT24H"
      },
      "latestAttempt": {
        "runId": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "hr-csv-1",
        "connectorType": "hr-csv",
        "receivedAt": "2026-12-21T21:59:36.945975Z",
        "lastActivityAt": "2026-12-21T21:59:37.410176Z",
        "closedAt": "2026-12-21T21:59:37.410176Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": null,
        "claims": {
          "startedAt": "2026-12-21T21:59:36.517172Z",
          "finishedAt": "2026-12-21T21:59:37.396887Z",
          "sourceIdentity": null
        }
      },
      "latestClosedAttempt": {
        "runId": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "hr-csv-1",
        "connectorType": "hr-csv",
        "receivedAt": "2026-12-21T21:59:36.945975Z",
        "lastActivityAt": "2026-12-21T21:59:37.410176Z",
        "closedAt": "2026-12-21T21:59:37.410176Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": null,
        "claims": {
          "startedAt": "2026-12-21T21:59:36.517172Z",
          "finishedAt": "2026-12-21T21:59:37.396887Z",
          "sourceIdentity": null
        }
      },
      "latestPublished": {
        "runId": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "hr-csv-1",
        "connectorType": "hr-csv",
        "receivedAt": "2026-12-21T21:59:36.945975Z",
        "lastActivityAt": "2026-12-21T21:59:37.410176Z",
        "closedAt": "2026-12-21T21:59:37.410176Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": null,
        "claims": {
          "startedAt": "2026-12-21T21:59:36.517172Z",
          "finishedAt": "2026-12-21T21:59:37.396887Z",
          "sourceIdentity": null
        }
      },
      "latestComplete": {
        "runId": "7a238e5d-fba8-4efd-9906-7e2bf1deac2c",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "hr-csv-1",
        "connectorType": "hr-csv",
        "receivedAt": "2026-12-21T21:59:36.945975Z",
        "lastActivityAt": "2026-12-21T21:59:37.410176Z",
        "closedAt": "2026-12-21T21:59:37.410176Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": null,
        "claims": {
          "startedAt": "2026-12-21T21:59:36.517172Z",
          "finishedAt": "2026-12-21T21:59:37.396887Z",
          "sourceIdentity": null
        }
      },
      "openRun": null,
      "unsuccessfulSinceLatestPublished": [],
      "unsuccessfulSinceLatestPublishedCount": 0,
      "runHistoryTruncated": false,
      "limitations": [
        "export-file-not-the-live-system"
      ],
      "epoch": "f75507a9d8a8cbceb59158f1b1bdacad"
    }
  ]
};

export const LAB_SOURCE_DETAIL: ProjectionSourceDocument = {
  "context": {
    "evaluatedAt": "2026-12-21T22:15:08.545141200Z",
    "configurationDigest": "06aefcc518736eebe8c119726219cc9c",
    "epochs": {
      "hr": "f75507a9d8a8cbceb59158f1b1bdacad",
      "corp-ad": "cbb76e3c24a007c8b99677e63ea1b887"
    }
  },
  "source": {
    "source": "corp-ad",
    "configured": true,
    "connectorInstance": "corp-ad-dc1",
    "connectorType": "active-directory",
    "configuredBoundary": [
      {
        "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
        "kind": "object",
        "type": "ad.computer",
        "legacy": false
      },
      {
        "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
        "kind": "object",
        "type": "ad.group",
        "legacy": false
      },
      {
        "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
        "kind": "object",
        "type": "ad.organizational-unit",
        "legacy": false
      },
      {
        "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
        "kind": "object",
        "type": "ad.user",
        "legacy": false
      },
      {
        "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
        "kind": "relationship",
        "type": "ad.member-of",
        "legacy": false
      },
      {
        "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
        "kind": "relationship",
        "type": "ad.primary-group",
        "legacy": false
      }
    ],
    "configuredIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
    "boundIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
    "health": "SUCCEEDING",
    "healthFindings": [],
    "identityConfidence": "CONFIRMED",
    "identityFindings": [],
    "latestIdentityConfirmation": {
      "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
      "status": "PUBLISHED",
      "outcome": "COMPLETE",
      "consistency": "BRACKETED",
      "connectorInstance": "corp-ad-dc1",
      "connectorType": "active-directory",
      "receivedAt": "2026-12-21T21:59:48.106149Z",
      "lastActivityAt": "2026-12-21T21:59:50.383688Z",
      "closedAt": "2026-12-21T21:59:50.383688Z",
      "closeReason": null,
      "rejectionBasis": null,
      "expectedSourceIdentity": null,
      "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
      "claims": {
        "startedAt": "2026-12-21T21:59:47.768412Z",
        "finishedAt": "2026-12-21T21:59:50.377363Z",
        "sourceIdentity": null
      }
    },
    "freshness": {
      "state": "FRESH",
      "anchor": "2026-12-21T21:59:48.106149Z",
      "intervalEnd": "2026-12-21T21:59:50.383688Z",
      "age": "PT15M20.4389922S",
      "threshold": "PT6H"
    },
    "latestAttempt": {
      "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
      "status": "PUBLISHED",
      "outcome": "COMPLETE",
      "consistency": "BRACKETED",
      "connectorInstance": "corp-ad-dc1",
      "connectorType": "active-directory",
      "receivedAt": "2026-12-21T21:59:48.106149Z",
      "lastActivityAt": "2026-12-21T21:59:50.383688Z",
      "closedAt": "2026-12-21T21:59:50.383688Z",
      "closeReason": null,
      "rejectionBasis": null,
      "expectedSourceIdentity": null,
      "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
      "claims": {
        "startedAt": "2026-12-21T21:59:47.768412Z",
        "finishedAt": "2026-12-21T21:59:50.377363Z",
        "sourceIdentity": null
      }
    },
    "latestClosedAttempt": {
      "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
      "status": "PUBLISHED",
      "outcome": "COMPLETE",
      "consistency": "BRACKETED",
      "connectorInstance": "corp-ad-dc1",
      "connectorType": "active-directory",
      "receivedAt": "2026-12-21T21:59:48.106149Z",
      "lastActivityAt": "2026-12-21T21:59:50.383688Z",
      "closedAt": "2026-12-21T21:59:50.383688Z",
      "closeReason": null,
      "rejectionBasis": null,
      "expectedSourceIdentity": null,
      "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
      "claims": {
        "startedAt": "2026-12-21T21:59:47.768412Z",
        "finishedAt": "2026-12-21T21:59:50.377363Z",
        "sourceIdentity": null
      }
    },
    "latestPublished": {
      "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
      "status": "PUBLISHED",
      "outcome": "COMPLETE",
      "consistency": "BRACKETED",
      "connectorInstance": "corp-ad-dc1",
      "connectorType": "active-directory",
      "receivedAt": "2026-12-21T21:59:48.106149Z",
      "lastActivityAt": "2026-12-21T21:59:50.383688Z",
      "closedAt": "2026-12-21T21:59:50.383688Z",
      "closeReason": null,
      "rejectionBasis": null,
      "expectedSourceIdentity": null,
      "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
      "claims": {
        "startedAt": "2026-12-21T21:59:47.768412Z",
        "finishedAt": "2026-12-21T21:59:50.377363Z",
        "sourceIdentity": null
      }
    },
    "latestComplete": {
      "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
      "status": "PUBLISHED",
      "outcome": "COMPLETE",
      "consistency": "BRACKETED",
      "connectorInstance": "corp-ad-dc1",
      "connectorType": "active-directory",
      "receivedAt": "2026-12-21T21:59:48.106149Z",
      "lastActivityAt": "2026-12-21T21:59:50.383688Z",
      "closedAt": "2026-12-21T21:59:50.383688Z",
      "closeReason": null,
      "rejectionBasis": null,
      "expectedSourceIdentity": null,
      "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
      "claims": {
        "startedAt": "2026-12-21T21:59:47.768412Z",
        "finishedAt": "2026-12-21T21:59:50.377363Z",
        "sourceIdentity": null
      }
    },
    "openRun": null,
    "unsuccessfulSinceLatestPublished": [],
    "unsuccessfulSinceLatestPublishedCount": 0,
    "runHistoryTruncated": false,
    "limitations": [
      "bracketed-is-not-atomic",
      "incremental-deletions-invisible"
    ],
    "epoch": "cbb76e3c24a007c8b99677e63ea1b887"
  },
  "coverage": [
    {
      "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
      "kind": "object",
      "type": "ad.computer",
      "legacy": false,
      "inConfiguredScope": true,
      "requestedByLatestAttempt": true,
      "latestResult": "COMPLETE_ELIGIBLE",
      "latestAttempt": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "latestCoverage": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositive": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestEligibleForAbsence": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositiveEligibility": "eligible",
      "freshness": {
        "state": "FRESH",
        "anchor": "2026-12-21T21:59:48.106149Z",
        "intervalEnd": "2026-12-21T21:59:50.383688Z",
        "age": "PT15M20.4389922S",
        "threshold": "PT6H"
      },
      "findings": []
    },
    {
      "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
      "kind": "object",
      "type": "ad.group",
      "legacy": false,
      "inConfiguredScope": true,
      "requestedByLatestAttempt": true,
      "latestResult": "COMPLETE_ELIGIBLE",
      "latestAttempt": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "latestCoverage": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositive": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestEligibleForAbsence": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositiveEligibility": "eligible",
      "freshness": {
        "state": "FRESH",
        "anchor": "2026-12-21T21:59:48.106149Z",
        "intervalEnd": "2026-12-21T21:59:50.383688Z",
        "age": "PT15M20.4389922S",
        "threshold": "PT6H"
      },
      "findings": []
    },
    {
      "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
      "kind": "object",
      "type": "ad.organizational-unit",
      "legacy": false,
      "inConfiguredScope": true,
      "requestedByLatestAttempt": true,
      "latestResult": "COMPLETE_ELIGIBLE",
      "latestAttempt": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "latestCoverage": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositive": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestEligibleForAbsence": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositiveEligibility": "eligible",
      "freshness": {
        "state": "FRESH",
        "anchor": "2026-12-21T21:59:48.106149Z",
        "intervalEnd": "2026-12-21T21:59:50.383688Z",
        "age": "PT15M20.4389922S",
        "threshold": "PT6H"
      },
      "findings": []
    },
    {
      "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
      "kind": "object",
      "type": "ad.user",
      "legacy": false,
      "inConfiguredScope": true,
      "requestedByLatestAttempt": true,
      "latestResult": "COMPLETE_ELIGIBLE",
      "latestAttempt": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "latestCoverage": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositive": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestEligibleForAbsence": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositiveEligibility": "eligible",
      "freshness": {
        "state": "FRESH",
        "anchor": "2026-12-21T21:59:48.106149Z",
        "intervalEnd": "2026-12-21T21:59:50.383688Z",
        "age": "PT15M20.4389922S",
        "threshold": "PT6H"
      },
      "findings": []
    },
    {
      "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
      "kind": "relationship",
      "type": "ad.member-of",
      "legacy": false,
      "inConfiguredScope": true,
      "requestedByLatestAttempt": true,
      "latestResult": "COMPLETE_ELIGIBLE",
      "latestAttempt": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "latestCoverage": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositive": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestEligibleForAbsence": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositiveEligibility": "eligible",
      "freshness": {
        "state": "FRESH",
        "anchor": "2026-12-21T21:59:48.106149Z",
        "intervalEnd": "2026-12-21T21:59:50.383688Z",
        "age": "PT15M20.4389922S",
        "threshold": "PT6H"
      },
      "findings": []
    },
    {
      "partition": "subtree:ou=idv-sample-bank,dc=lab,dc=identivyr,dc=test",
      "kind": "relationship",
      "type": "ad.primary-group",
      "legacy": false,
      "inConfiguredScope": true,
      "requestedByLatestAttempt": true,
      "latestResult": "COMPLETE_ELIGIBLE",
      "latestAttempt": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "status": "PUBLISHED",
        "outcome": "COMPLETE",
        "consistency": "BRACKETED",
        "connectorInstance": "corp-ad-dc1",
        "connectorType": "active-directory",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "lastActivityAt": "2026-12-21T21:59:50.383688Z",
        "closedAt": "2026-12-21T21:59:50.383688Z",
        "closeReason": null,
        "rejectionBasis": null,
        "expectedSourceIdentity": null,
        "sourceIdentity": "S-1-5-21-3488070186-2137355806-1165796795",
        "claims": {
          "startedAt": "2026-12-21T21:59:47.768412Z",
          "finishedAt": "2026-12-21T21:59:50.377363Z",
          "sourceIdentity": null
        }
      },
      "latestCoverage": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositive": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestEligibleForAbsence": {
        "runId": "f3c6296f-3a0f-49f6-9a43-959003517909",
        "runStatus": "PUBLISHED",
        "runOutcome": "COMPLETE",
        "receivedAt": "2026-12-21T21:59:48.106149Z",
        "status": "COMPLETE",
        "consistency": "BRACKETED"
      },
      "latestPositiveEligibility": "eligible",
      "freshness": {
        "state": "FRESH",
        "anchor": "2026-12-21T21:59:48.106149Z",
        "intervalEnd": "2026-12-21T21:59:50.383688Z",
        "age": "PT15M20.4389922S",
        "threshold": "PT6H"
      },
      "findings": []
    }
  ]
};

export const LAB_SESSION: AdminSession = {
  "subject": "27942e04-c626-463f-98d7-e08cb04107f5",
  "username": "idv-admin",
  "roles": [
    "platform-admin"
  ],
  "authenticationLevel": "mfa",
  "authenticatedAt": "2026-12-21T22:12:35Z",
  "expiresAt": "2026-12-21T22:17:35Z"
};
