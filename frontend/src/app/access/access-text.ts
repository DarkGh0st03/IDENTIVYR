import { AccessEvaluation, RowPart, StepKind } from './access.models';

/**
 * Presentation of the access API's vocabulary. A text never says more than the API: an UNKNOWN is not a refusal of
 * access, a POTENTIAL is not a confirmed access, and a DENIED speaks only of what was evaluated.
 */
export interface VerdictText {
  /** Also the style of the verdict; "unrecognised" when the console cannot interpret the answer. */
  tone: 'confirmed' | 'denied' | 'potential' | 'unknown' | 'unrecognised';
  symbol: string;
  title: string;
  explanation: string;
}

/** The end of a potential title. Without the direct access in the answer, the title says nothing about it. */
const NOT_CONFIRMED = 'not a confirmed access';
const NO_DIRECT = 'one step away, and no direct access was found';
const NO_DIRECT_SUPPOSED = `${NO_DIRECT} under a hypothesis`;
const MAY_EXIST = 'one step away, and the subject may have the access already';

const STEP_EXPLANATION =
  'The subject could take this access itself with the step below, if every open condition holds. Nobody saw it take the step, and the core does not say that the step would succeed.';

const VERDICTS: Readonly<Record<string, VerdictText>> = {
  'CONFIRMED/CONTEMPORARY': {
    tone: 'confirmed',
    symbol: '✓',
    title: 'Confirmed',
    explanation: 'The evaluated data grant this request, on current evidence.',
  },
  'CONFIRMED/UNCERTAIN': {
    tone: 'confirmed',
    symbol: '✓?',
    title: 'Confirmed, with uncertain evidence',
    explanation: 'The evaluated data grant this request, but the evidence has reservations: the reasons below say which.',
  },
  'DENIED/CONTEMPORARY': {
    tone: 'denied',
    symbol: '✕',
    title: 'Denied',
    explanation: 'The evaluated data were complete and contain no grant for this request, on current evidence.',
  },
  'DENIED/UNCERTAIN': {
    tone: 'denied',
    symbol: '✕?',
    title: 'Denied, with uncertain evidence',
    explanation:
      'The evaluated data contain no grant for this request, but the evidence has reservations: the reasons below say which.',
  },
  'POTENTIAL/CONTEMPORARY': {
    tone: 'potential',
    symbol: '…',
    title: `Potential: ${NOT_CONFIRMED}`,
    explanation: STEP_EXPLANATION,
  },
  'POTENTIAL/UNCERTAIN': {
    tone: 'potential',
    symbol: '…?',
    title: `Potential, with uncertain evidence: ${NOT_CONFIRMED}`,
    explanation:
      `${STEP_EXPLANATION} The evidence of the step has reservations too: the reasons below say which.`,
  },
  'UNKNOWN/null': {
    tone: 'unknown',
    symbol: '?',
    title: 'Not determinable',
    explanation: 'The evaluator cannot tell whether this request is allowed. The access may exist or not.',
  },
};

/** The question of the directory is a membership, and a membership is not yet an access to anything (ADR-050). */
const MEMBERSHIP: Readonly<Record<string, string>> = {
  'CONFIRMED/CONTEMPORARY': 'The directory stores this membership, on current evidence.',
  'CONFIRMED/UNCERTAIN': 'The directory stores this membership, but the evidence has reservations: the reasons below say which.',
  'DENIED/CONTEMPORARY': 'The evaluated data were complete and do not contain this membership, on current evidence.',
  'DENIED/UNCERTAIN': 'The evaluated data do not contain this membership, but the evidence has reservations: the reasons below say which.',
  'UNKNOWN/null': 'The evaluator cannot tell whether this is a member of the group. It may be one or not.',
};

/**
 * The text of an outcome with its currency. A combination the format does not have, or "definitive" where the format
 * excludes it, is shown as it is and interpreted as nothing: never as the nearest known outcome.
 */
export function verdict(answer: Pick<AccessEvaluation, 'outcome' | 'currency' | 'definitive' | 'conditionalOn' | 'question' | 'directAccess'>): VerdictText {
  const key = `${answer.outcome}/${answer.currency}`;
  const general = Object.hasOwn(VERDICTS, key) ? VERDICTS[key] : undefined;
  let known =
    general && answer.question.domain === 'active-directory-membership' && Object.hasOwn(MEMBERSHIP, key)
      ? { ...general, explanation: MEMBERSHIP[key] }
      : general;
  const contradictory = answer.definitive !== false && !(answer.definitive === true && isEstablishable(key));
  if (known === undefined || contradictory) {
    return {
      tone: 'unrecognised',
      symbol: '!',
      title: 'Answer not recognised',
      explanation: `The core reported outcome ${answer.outcome}, currency ${answer.currency}, definitive ${answer.definitive}. The console cannot interpret this combination: conclude nothing from it.`,
    };
  }
  const direct = answer.outcome === 'POTENTIAL' ? answer.directAccess : undefined;
  if (direct !== undefined) {
    // The step can be observed while only the denial supposes something: the title keeps the two apart.
    const supposed = direct.conditionalOn.length > 0 && answer.conditionalOn.length === 0;
    const end = direct.outcome === 'UNKNOWN' ? MAY_EXIST : supposed ? NO_DIRECT_SUPPOSED : NO_DIRECT;
    known = { ...known, title: known.title.replace(NOT_CONFIRMED, end) };
  }
  // A hypothesis belongs to the conclusion itself: "denied" and "denied if the user is in g" are different answers.
  return answer.conditionalOn.length > 0 ? { ...known, title: `${known.title} (under a hypothesis)` } : known;
}

function isEstablishable(verdict: string): boolean {
  return verdict === 'CONFIRMED/CONTEMPORARY' || verdict === 'DENIED/CONTEMPORARY';
}

/** The one step of a POTENTIAL, as what the subject would have to do. */
const STEP_TEXT: Readonly<Record<string, string>> = {
  'create-pod-as': 'run a pod as this ServiceAccount',
  'impersonate-service-account': 'act as this ServiceAccount by impersonation',
  'set-role': 'switch to this role with SET ROLE',
  'admin-self-grant': 'grant itself this role, which it administers',
};

export function stepText(name: string): string | null {
  return Object.hasOwn(STEP_TEXT, name) ? STEP_TEXT[name] : null;
}

/** What a denial says it did not look at. */
const PATH_TEXT: Readonly<Record<string, string>> = {
  'account-or-namespace-not-observed': 'A ServiceAccount or a namespace that was not observed',
  bind: 'The right to bind a role with more permissions',
  'change-of-a-workload': 'Changing a workload that runs as another account',
  'client-certificate-for-another-identity': 'A client certificate for another identity',
  'constrained-impersonation': 'Impersonation limited by its own rules',
  'creation-of-a-workload': 'Creating a workload that runs as another account',
  createrole: 'What a role with CREATEROLE can give itself',
  'ephemeral-container-in-a-running-pod': 'Adding a container to a running pod',
  escalate: 'The right to write a role with more permissions',
  'exec-in-a-running-pod': 'Running a command in a running pod',
  'impersonation-of-a-user-or-group': 'Acting as a user or a group by impersonation',
  'login-as-another-role': 'Logging in as another role',
  'more-than-one-step': 'More than one step',
  'namespace-not-observed': 'A namespace that is not read',
  'node-proxy': 'The proxy to a node',
  'program-or-file-on-the-server': 'A program or a file on the machine of the server',
  'security-definer-function': 'A function that runs with the privileges of its owner',
  'setting-of-a-role-or-database': 'A setting of a role or of a database',
  'token-already-issued': 'A token of another account that exists already',
  'token-in-a-secret': 'A token kept in a secret',
  'token-request': 'Asking for a token of another account',
  'view-of-another-role': 'A view that reads with the privileges of another role',
};

/** What a way that nobody looked for is, in words. null: the console does not know the code. */
export function pathText(code: string): string | null {
  return Object.hasOwn(PATH_TEXT, code) ? PATH_TEXT[code] : null;
}

/** What the detail of a reason means, where the detail is itself made of codes. null: it is shown as it is. */
export function detailMeaning(code: string, detail: string): string | null {
  if (code === 'path-not-modelled') {
    return pathText(detail);
  }
  if (code === 'step-not-decided') {
    // step/identity/why: the identity is a name of the source, and only the two ends are codes.
    const step = stepText(detail.slice(0, Math.max(0, detail.indexOf('/'))));
    const why = codeMeaning(detail.slice(detail.lastIndexOf('/') + 1));
    return step === null || why === null ? null : `Whether it could ${step}. ${why}`;
  }
  if (code === 'role-settings-not-observed' && detail === 'pg.role/any') {
    return 'Another role. The core cannot tell which one.';
  }
  return null;
}

export const LAYER_TEXT: Readonly<Record<string, string>> = {
  L1: 'L1: what the authorization data of the target grant',
  L2: 'L2: restrictions on the data or object, beyond the authorization',
  L3: 'L3: whether the subject can reach the target at all, for example log in',
  L4: 'L4: conditions outside the target',
};

export const STEP_KIND_TEXT: Readonly<Record<StepKind, string>> = {
  DECLARATION: 'Observed declaration',
  MEMBERSHIP: 'Observed membership',
  IDENTITY_SWITCH: 'Observed ability to act as another principal',
  RULE: 'Rule of the target (known, not observed)',
  ASSUMPTION: 'Assumption (not observed)',
};

/**
 * What the projection says about one fact (ADR-042). These codes reach every answer that rests on observations, whatever its
 * domain. The codes about the health of a whole source are not here: they do not describe a fact.
 */
export const EVIDENCE_CODE_TEXT: Readonly<Record<string, string>> = {
  'absence-not-eligible': 'This reading cannot establish that something is absent.',
  'different-connector-instance': 'Another connector read this earlier. It is history, not the current state.',
  'endpoint-not-contemporary': 'The evidence about one end of this link has reservations or is not current.',
  'endpoint-not-observed-in-complete-run': 'A later complete reading did not find one end of this link.',
  'endpoint-unresolved': 'The link names an object that was not observed. It may lie outside what is read.',
  'endpoints-from-different-runs': 'The two ends of this link were read by different discoveries.',
  'entry-fuzzy': 'This part of the source was not read at one moment, so changes during the reading can be mixed in.',
  'entry-partial': 'This part of the source was read only in part.',
  'freshness-undetermined': 'The age of the evidence cannot be told, because its time is later than the evaluation.',
  'later-attempt-unsuccessful': 'A later discovery did not succeed, so this may have changed since.',
  'legacy-entry-without-partition': 'It is not recorded which part of the source this came from.',
  'negative-observation-not-proof-of-deletion': 'A complete reading did not find the object. That does not prove that it was deleted.',
  'negative-observation-not-renewed': 'The source was read again since, and that reading did not record the absence again.',
  'negative-observation-stale': 'The reading that did not find the object is older than its freshness threshold.',
  'not-observed-by-latest-evidence': 'The latest reading did not find this, and could not establish that it is absent.',
  'observation-concurrent-change-possible': 'The object may have changed while it was read.',
  'observation-unresolved-reference': 'The object named something that could not be resolved when it was read.',
  'run-outcome-partial': 'The discovery that read this did not complete every part.',
  'source-not-configured': 'The source is not configured any more. What was read from it is history.',
  'unsupported-entry': 'The connector does not support this part of the source.',
};

/** What the codes of reasons, findings and conditions mean. A code that is not here is shown as it is. */
const CODE_TEXT: Readonly<Record<string, string>> = {
  ...EVIDENCE_CODE_TEXT,
  assumption: 'The answer uses a hypothesis that nobody observed.',
  'authoritative-source-identity-not-verified': 'It was not verified that the people data come from the expected system.',
  'access-of-unlisted-subjects': 'A subject of this kind that nobody observed would have the access, or could give it to itself.',
  'ambiguous-owner': 'More than one owner of the object was observed, so none of them was chosen.',
  'ambiguous-name': 'More than one observed object has this name, so none of them was chosen.',
  'column-not-observed': 'No grant on this column alone was observed. The console cannot tell whether the column exists.',
  'columns-not-observed': 'The columns of this object are not observed.',
  'consistency-scope-not-recorded': 'It is not recorded which readings belong together.',
  'contact-not-representable': 'The connector cannot read which groups a contact belongs to.',
  'contradictory-facts': 'The observed facts about the object contradict each other.',
  'coverage-complete-not-eligible': 'This part of the source was read to the end, but the reading cannot establish that something is absent.',
  'coverage-abandoned-run': 'The last discovery of this part of the source was given up before its end.',
  'coverage-failed': 'The last reading of this part of the source failed.',
  'coverage-failed-run': 'The last discovery of this part of the source failed.',
  'coverage-never-attempted': 'This part of the source was never read.',
  'coverage-not-fresh': 'The coverage is older than its freshness threshold.',
  'coverage-not-reported': 'The projection does not report whether this part of the source was covered.',
  'coverage-partial': 'The last reading of this part of the source did not get all of it.',
  'coverage-rejected-run': 'The last discovery of this part of the source was rejected.',
  'coverage-unsupported': 'The connector cannot read this part of the source.',
  'cross-consistency-scope': 'The facts were read apart from each other, so they may not describe one single moment.',
  'cross-domain-membership-not-observed': 'The account belongs to another domain, whose memberships are not observed here.',
  'cross-source-evidence-not-simultaneous': 'The people and the accounts were not read at the same moment.',
  'evidence-from-superseded-connector':
    'An earlier version of the connector read this, and it could miss members without saying so. A new discovery is needed.',
  'evidence-stale': 'The evidence is older than its freshness threshold.',
  'facts-incomplete': 'An object has fewer observed parts than it declares.',
  'facts-not-readable': 'An observed fact could not be interpreted.',
  'foreign-security-principal-not-representable': 'The connector cannot read which groups a principal of another domain belongs to.',
  'freshness-missing': 'The age of this reading is not reported.',
  'freshness-never-observed': 'This part of the source was never observed.',
  'granted-on-columns': 'The privilege is granted on single columns, and that grant reaches or may reach this role. It is not granted on the whole object.',
  'identity-in-question': 'The identity of the source is in conflict or not established.',
  'identity-not-recently-confirmed': 'The identity of the source was not confirmed recently.',
  'identity-switch-available':
    'The role can act as this other role with SET ROLE, or may be able to, and would then have or could have the privilege.',
  'incompatible-assumption': 'The hypothesis cannot be true for this subject.',
  'indirect-paths-not-modelled': 'Indirect ways to the same effect are not evaluated: the list below names them.',
  'member-list-not-observed': 'It was not read whom this group contains, and one of them could be the way in.',
  'member-of': 'The subject is a member of this group.',
  'path-not-modelled': 'The core did not look at these other ways, and the denial says nothing about them.',
  'pod-admitted': 'The cluster admits a pod that runs as this account.',
  'pod-runs': 'The pod is scheduled and runs.',
  'more-conditions': 'There are more conditions of this kind than the answer names.',
  'more-reasons': 'There are more reasons than the answer names.',
  'name-not-known-when-authorized': 'The target may not see the object name when it authorizes this action.',
  'no-dependency-entry': 'No reading that could answer this is recorded, so nothing follows from what was not found.',
  'no-such-request': 'No statement needs this privilege on an object of this kind, so there is nothing to grant or deny.',
  'not-a-standard-http-method': 'The verb is not a standard HTTP method. The answer says nothing about the usual methods.',
  'not-requested-by-latest-attempt': 'The latest discovery did not ask for this part of the source.',
  'object-type-contradicted': 'The object was observed with another type than the one asked about.',
  'object-not-observed': 'The object was not observed. It may exist or not.',
  'out-of-domain': 'The evaluator does not cover this case.',
  'outside-configured-scope': 'This part of the source is outside the configured scope.',
  'owner-can-grant': 'The role is or may become the owner of the object, and an owner can grant itself the privilege.',
  'primary-group-not-observed': 'The primary group of the account was not read.',
  'premise-unknown': 'The current state of a fact the grant would need is unknown.',
  'request-name-not-given': 'A grant exists for named objects only, and the question names none.',
  'requested-groups-impersonable': 'The request names no group, or only groups that the subject may impersonate too.',
  'resource-scope-not-observed': 'It is not known whether this resource belongs to a namespace.',
  'role-change-available':
    'The role can grant itself this other role, or may be able to, and would then have or could have the privilege.',
  'run-order-ambiguous': 'The order of the discovery runs is ambiguous.',
  'server-version-not-determined': 'The version of the server could not be told from what was observed.',
  'service-account-exists': 'This service account still exists.',
  'service-account-not-observed': 'The grant names a service account that was not observed.',
  'session-runs-set-role': 'A session of this role runs SET ROLE.',
  'step-not-decided': 'It is not known whether the subject could take this step, which would lead to the access.',
  'subject-changes-its-memberships': 'The role grants itself the membership.',
  'subject-not-evaluable': 'The evaluator cannot be asked about this subject.',
  'subject-not-readable': 'A grant names a subject that could not be interpreted, so it is in no list.',
  'subject-not-observed': 'The subject was not observed. It may exist or not.',
  'subject-type-not-evaluable': 'The evaluator cannot be asked about subjects of this type.',
  'subjects-incomplete': 'The subjects of a grant were not all read, so one of them may be in no list.',
  'unresolved-reference': 'A fact refers to a role that was not observed.',
  'work-limit-reached': 'The work of one question is bounded, and it ran out before every subject was evaluated.',
  'database-connection-limit-is-zero': 'The database accepts no connection, because its limit is 0.',
  'database-is-invalid': 'The database was left behind by a deletion that did not finish. Nobody can connect to it.',
  'database-takes-no-connection': 'The database is set to accept no connection.',
  'foreign-data-not-observed': 'This is a foreign table: its rows are on another server, which is not observed here.',
  'login-admitted': 'The server admits the login of the role to this database.',
  'materialized-view-state-not-observed': 'This is a materialized view: whether and when it was filled, and with what, is not observed.',
  'no-policy-lets-a-row-through': 'Row security is on, and no policy lets a row through for this role.',
  'owner-can-change-row-security': 'The role is or may become the owner of the table, and an owner can change or switch off its row security.',
  'password-expired': 'The password of the role is no longer valid, so a login with it would be refused.',
  'pg-hba-not-observed': 'The rules of the server about who may log in, and from where (pg_hba.conf), are not observed.',
  'policy-not-evaluated': 'This policy exists and applies to the role, or may apply. Its expression was not evaluated, so it is not known which rows it lets through.',
  'privilege-not-held': 'The role does not have this privilege.',
  'role-cannot-log-in': 'The role is not allowed to log in (NOLOGIN).',
  'role-settings-not-observed':
    'The role as it is would be refused, or would find no row. A session of it could begin as another role, by a setting of the role or of the database that is not observed.',
  'role-connection-limit-is-zero': 'The role may open no connection, because its limit is 0.',
  'view-definition-not-observed': 'This is a view: its rows are those of other tables, and what it reads is not observed.',
  'user-groups-not-observed': 'The groups of the user are not observed, and a grant to one of them would decide.',
};

/** Reasons of a DENIED that name another way to what was asked. Beside the verdict, because "denied" alone would hide them. */
const RELATED_WAYS: ReadonlySet<string> = new Set([
  'granted-on-columns',
  'identity-switch-available',
  'owner-can-grant',
  'role-change-available',
]);

export function namesRelatedWay(answer: Pick<AccessEvaluation, 'outcome' | 'reasons'>): boolean {
  return answer.outcome === 'DENIED' && answer.reasons.some((r) => RELATED_WAYS.has(r.code));
}

/** The same for the parts of a question about rows, where an owner has one way more. */
export function namesOtherWayToRows(part: Pick<RowPart, 'outcome' | 'reasons'>): boolean {
  return part.outcome === 'DENIED' && part.reasons.some((r) => RELATED_WAYS.has(r.code) || r.code === 'owner-can-change-row-security');
}

/** A denial that leaves open whether the subject could take the access itself. */
export function leavesStepOpen(answer: Pick<AccessEvaluation, 'outcome' | 'reasons'>): boolean {
  return answer.outcome === 'DENIED' && answer.reasons.some((r) => r.code === 'step-not-decided');
}

export function codeMeaning(code: string): string | null {
  return Object.hasOwn(CODE_TEXT, code) ? CODE_TEXT[code] : null;
}

const UNMODELLED_TEXT: Readonly<Record<string, string>> = {
  'other-authorizers': 'Other authorizers, such as webhooks or ABAC',
  'admission-control': 'Admission control, which can refuse a granted request',
  impersonation: 'Acting as another user by impersonation',
  'impersonation-of-a-user-or-group': 'Acting as another user or as a group by impersonation',
  'indirect-grants': 'Access that a grant allows to obtain indirectly',
  'client-certificate-groups': 'Groups carried by a client certificate',
  'aggregated-api-servers': 'Aggregated API servers',
  views: 'Views, which read with the privileges of their owner',
  'security-definer-functions': 'Functions that run with the privileges of their owner',
  triggers: 'Triggers, which run on the changes of others',
  'row-security': 'Row security, which can hide or refuse rows',
  'server-programs-and-files': 'Programs and files on the machine of the server',
  'policy-expressions': 'The expressions of the policies, which decide row by row',
  'role-and-database-settings': 'Settings of the role and of the database, which can change the role at login or make transactions read-only',
  'other-domains': 'Groups and members of other domains',
  'sid-history': 'Identifiers kept from an earlier domain (SID history)',
  'computed-groups': 'Groups the system computes at logon, such as Authenticated Users',
  'permissions-on-directory-objects': 'Permissions on the directory itself, such as the right to add a member',
  createrole: 'What a role with CREATEROLE can give itself',
};

export function unmodelledText(code: string): string {
  return Object.hasOwn(UNMODELLED_TEXT, code) ? UNMODELLED_TEXT[code] : code;
}

export const FIELD_TEXT: Readonly<Record<string, string>> = {
  kind: 'Subject kind',
  identityId: 'Person',
  action: 'Action',
  privilege: 'Privilege',
  verb: 'Verb',
  apiGroup: 'API group',
  resource: 'Resource',
  subresource: 'Subresource',
  namespace: 'Namespace',
  url: 'URL path',
  declaredGroups: 'Supposed groups',
  command: 'Statement',
  login: 'Supposed about the login',
};

/**
 * Text from a source or a question, with what nobody sees made visible as its code point: controls, bidirectional
 * marks, zero-width and blank characters, variation selectors, unusual spaces, and ordinary spaces that the page would
 * swallow (at the ends, or repeated). Two names that differ only in these would look the same, and a mark could
 * reorder the text around it.
 */
export function visible(text: string): string {
  return text.replace(UNSEEN, (run) => [...run].map((c) => `‹U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}›`).join(''));
}

// U+2800 is a symbol by its category, and blank to the eye.
const UNSEEN = /[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}|^ +| +$| {2,}/gu;
