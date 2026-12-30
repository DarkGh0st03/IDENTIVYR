import { codeMeaning, visible } from '../access/access-text';
import { Change, EvaluationDocument, EvaluationSummary, Finding, FindingDocument, NotEvaluableObject, ObjectRef } from './governance.models';

/** Own keys only, so that a value such as "constructor" is never looked up. An unknown value is shown as it is. */
export function textOf(texts: Readonly<Record<string, string>>, value: string): string {
  return Object.hasOwn(texts, value) ? texts[value] : value;
}

export const RULE_TEXT: Readonly<Record<string, string>> = {
  G01: 'Account of a person who left',
  G02: 'Identity without a valid owner',
  G03: 'Role binding that is not as approved',
  G04: 'Privileged group whose members are not as approved',
  G05: 'Control that cannot see',
  G06: 'Account that leads to no person',
  G07: 'Person in two incompatible groups',
  G08: 'PostgreSQL membership or privilege not as approved',
  G09: 'Member or account that is not as midPoint decided',
  G10: 'Credential that does not meet its policy',
};

/** The title of a rule. One that is not known has its number beside this, and must not look like a rule without a name. */
export function ruleText(rule: string): string {
  return Object.hasOwn(RULE_TEXT, rule) ? RULE_TEXT[rule] : 'Rule that this console does not know';
}

export const SEVERITY_TEXT: Readonly<Record<string, string>> = { HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };

export const STATE_TEXT: Readonly<Record<string, string>> = { OPEN: 'Open', CLOSED: 'Closed' };

/** A finding that cannot be verified is open, and one that is absent is not known to be gone (ADR-051). */
export const CHANGE_TEXT: Readonly<Record<Change, string>> = {
  OPENED: 'New',
  UNCHANGED: 'Unchanged',
  CHANGED: 'Changed',
  NOT_VERIFIABLE: 'Could not be verified again: still open',
  CLOSED_COMPLIANT: 'Observed as compliant',
  CLOSED_ABSENT: 'No longer in the perimeter that is read; it may still exist',
};

/** For counts, which join the findings of every rule: why one was closed depends on the rule, and is said where the finding is. */
export const CHANGE_COUNT_TEXT: Readonly<Record<Change, string>> = {
  ...CHANGE_TEXT,
  CLOSED_COMPLIANT: 'Closed: no longer the case',
  CLOSED_ABSENT: 'Closed: no longer judged',
};

/**
 * A blind control that sees again (G05) is not a compliant object: what it saw is in its own findings. And an approval that is
 * absent is one that somebody withdrew: no reading was involved, so the perimeter has nothing to do with it (FR-094).
 * A person in two incompatible groups (G07) can be absent for either reason.
 */
export function changeText({ rule, object }: { rule: string; object: ObjectRef }, change: string): string {
  if (rule === 'G05' && change === 'CLOSED_COMPLIANT') {
    return 'The control could see again; what it saw is in its own findings';
  }
  if (isApproval(object.type) && change === 'CLOSED_ABSENT') {
    return 'No longer approved, so no longer expected';
  }
  if (rule === 'G07' && change === 'CLOSED_ABSENT') {
    return 'No longer judged: the person is no longer read, or the pair is no longer declared';
  }
  if (rule === 'G09' && change === 'CLOSED_ABSENT') {
    return 'No longer compared: it is no longer read, or the group is no longer entrusted to midPoint';
  }
  if (rule === 'G10' && change === 'CLOSED_COMPLIANT') {
    return 'No longer against the policy: the reasons say why, which need not be a renewed credential';
  }
  return textOf(CHANGE_TEXT, change);
}

/** A ClusterRoleBinding has no namespace: a slash before its name would show a namespace without a name. */
export function bindingName(namespace: string | null, name: string): string {
  return namespace ? `${visible(namespace)}/${visible(name)}` : visible(name);
}

/** Objects that no source has: the declarations do. Their reference must not look like that of something observed. */
const APPROVAL_TEXT = 'an approval in the declarations, not an observed object';
const DECLARED_TEXT: Readonly<Record<string, string>> = {
  'governance.approved-role-binding': APPROVAL_TEXT,
  'governance.approved-cluster-role-binding': APPROVAL_TEXT,
  'governance.approved-member': APPROVAL_TEXT,
  'governance.approved-database-membership': APPROVAL_TEXT,
  'governance.approved-database-grant': APPROVAL_TEXT,
  'governance.incompatible-groups': 'a pair of groups in the declarations, not an observed object',
  'governance.incompatible-group': 'a group of an incompatible pair in the declarations, not an object of this source: the reasons say how many accounts leave it open',
  'governance.midpoint-group': 'a group that the declarations entrust to midPoint, not an observed object',
  'credential-coverage': 'the whole source, not an observed object',
};

export function declaredText(type: string): string | null {
  return Object.hasOwn(DECLARED_TEXT, type) ? DECLARED_TEXT[type] : null;
}

/** Whether a type is that of an approval, which only the declarations have. */
export function isApproval(type: string): boolean {
  return declaredText(type) === APPROVAL_TEXT;
}

/** What G10 judges of an account, each with a finding of its own. */
export const AXIS_TEXT: Readonly<Record<string, string>> = {
  ACCOUNT_EXPIRY: 'the expiry of the account',
  PASSWORD_EXPIRY: 'the expiry of the password',
  PASSWORD_AGE: 'the age of the password',
  COVERAGE: 'what could not be read of its credentials',
};

/** The same, as the key of a finding names it: a reference that no source has. null: it is not one of them. */
export function axisText({ source, type, nativeId }: ObjectRef): string | null {
  const axis = nativeId.toUpperCase().replaceAll('-', '_');
  return source === 'governance' && type === 'credential-axis' && Object.hasOwn(AXIS_TEXT, axis) ? AXIS_TEXT[axis] : null;
}

export const CREDENTIAL_STATE_TEXT: Readonly<Record<string, string>> = {
  EXPIRED: 'Expired, and the account is still enabled',
  EXPIRING: 'It expires within the days of notice of the policy',
  EXPIRY_REQUIRED_BUT_NONE: 'The policy asks for an expiry, and none is set',
  OLDER_THAN_MAX_AGE: 'Older than the policy allows',
};

/** What was judged and how it is, in one line. */
export function credentialText(axis: string, state: string): string {
  return `${textOf(AXIS_TEXT, axis)}. ${textOf(CREDENTIAL_STATE_TEXT, state)}`;
}

export const KIND_TEXT: Readonly<Record<string, string>> = {
  'leaver-account': 'The account is enabled and its holder left',
  'no-valid-owner': 'No valid owner',
  'personal-role-without-person': 'A PostgreSQL role is declared to be of a person who is not there',
  'binding-divergence': 'The binding differs from its approval',
  'cluster-binding-divergence': 'The binding of the whole cluster differs from its approval',
  'approved-binding-missing': 'An approved binding was not found',
  'member-not-admitted': 'The member is not among those admitted to the group',
  'approved-member-missing': 'An approved member is not in the group',
  'account-without-person': 'Nothing read so far shows who answers for the account',
  'incompatible-membership': 'The person is in two groups that are declared incompatible',
  'database-membership-divergence': 'The membership of the PostgreSQL role differs from what is approved',
  'database-grant-divergence': 'The privileges on the PostgreSQL object differ from what is approved',
  'approved-database-membership-missing': 'An approved membership of a PostgreSQL role is not there as approved',
  'approved-database-grant-missing': 'Approved privileges on a PostgreSQL object are not there as approved',
  'entrusted-membership': 'The group does not have the members that midPoint decided',
  'entrusted-account': 'The state of the account is not the one that midPoint recorded',
  'credential-out-of-policy': 'The credential does not meet the declared policy',
  'control-not-evaluable': 'The control could not be evaluated: it says nothing about compliance',
};

export const PROBLEM_TEXT: Readonly<Record<string, string>> = {
  NOT_DECLARED: 'no owner is declared',
  OWNER_TERMINATED: 'the declared owner left',
  NOT_APPROVED: 'nobody approved it',
  ROLE_DIFFERS: 'it grants another role',
  SUBJECT_ADDED: 'it has subjects that were not approved',
  SUBJECT_MISSING: 'it has fewer subjects than approved',
  NO_IDENTIFIER: 'the directory gives no employee number for it',
  UNKNOWN_PERSON: 'its employee number is not in the HR data',
  PERSON_NO_LONGER_IN_HR: 'the person it leads to is no longer in the HR data',
  MISSING: 'a complete reading does not have it',
  MORE_THAN_APPROVED: 'it gives more than was approved',
  PARTIAL: 'what is there does not cover all that was approved',
  NOT_GIVEN_BY_MIDPOINT: 'the account is a member, and midPoint did not give it the role',
  COPIED_FROM_DIRECTORY: 'midPoint has the role only because it copied the membership from the directory',
  GIVEN_BUT_MISSING: 'midPoint gives the role, and the membership is not there',
  ENABLED_AGAINST_MIDPOINT: 'it is enabled, and midPoint recorded it as disabled',
  DISABLED_AGAINST_MIDPOINT: 'it is disabled, and midPoint recorded it as enabled',
};

/** The same problems, when they are of the person whom the declarations give a role to, and not of an account or of an owner. */
const ROLE_PROBLEM_TEXT: Readonly<Record<string, string>> = {
  PERSON_TERMINATED: 'the person left, and the role can still log in',
  PERSON_NO_LONGER_IN_HR: 'the person is no longer in the HR data',
  UNKNOWN_PERSON: 'the HR data never had this employee number',
};

export function problemText(kind: string, problem: string): string {
  return kind === 'personal-role-without-person' ? textOf(ROLE_PROBLEM_TEXT, problem) : textOf(PROBLEM_TEXT, problem);
}

/** What a finding is about. The title of its rule, but for a role of a person (G02): nobody asks who owns it. */
export function titleText(rule: string, kind: string | undefined): string {
  return kind === 'personal-role-without-person' ? 'Role of a person who is not there' : ruleText(rule);
}

export const OUTCOME_TEXT: Readonly<Record<string, string>> = {
  COMPLIANT: 'Compliant',
  VIOLATION: 'Violation',
  NOT_EVALUABLE: 'Not evaluable',
  NOT_APPLICABLE: 'Not applicable',
  ABSENT: 'No longer read, or withdrawn',
};

const REASON_TEXT: Readonly<Record<string, string>> = {
  'directory-account-not-observed': 'midPoint knows an account that was not read here. It may be in another part of the directory.',
  'entrusted-group-not-current': 'The group was not read in the directory, so none of its members was looked at.',
  'entrustment-withdrawn': 'The declarations no longer entrust the group to midPoint, so it is no longer compared. Nothing was put right by this.',
  'given-by-midpoint': 'midPoint gives the role, by somebody\'s decision or by a rule.',
  'judged-by-account': 'What is wrong with this person is said of their account.',
  'judged-by-g01': 'Rule G01 already accuses this account.',
  'judged-by-g04': 'Rule G04 already accuses this member.',
  'midpoint-account-not-current': 'What midPoint keeps of the account is not current.',
  'midpoint-account-not-there': 'midPoint takes the account for deleted, and the directory has it.',
  'midpoint-account-of-several-people': 'midPoint gives the same account to more than one person.',
  'midpoint-account-state-not-observed': 'midPoint does not say whether the account is enabled.',
  'midpoint-account-without-identifier': 'What midPoint keeps of the account has no identifier of the directory.',
  'midpoint-change-time-not-observed': 'midPoint has no time of the last change, so what it said when the directory was read is not known.',
  'midpoint-changed-since-directory-was-read': 'midPoint changed the person or a role of theirs shortly before the directory was read, or after. The next readings decide.',
  'midpoint-membership-not-current': 'What midPoint says of the membership is not current.',
  'midpoint-not-completely-read': 'midPoint was not read completely, or not recently.',
  'midpoint-observation-not-current': 'What midPoint says is not current.',
  'midpoint-origin-not-known': 'Where the assignment in midPoint comes from is not known, so nobody can say that somebody decided it.',
  'midpoint-person-state-not-observed': 'midPoint does not say whether the person is active.',
  'midpoint-read-before-directory': 'midPoint was read before the directory. It has to be read after it.',
  'midpoint-role-is-not-of-this-group': 'In midPoint the declared role keeps another group, or none.',
  'midpoint-role-not-current': 'The role in the declarations was not read in midPoint.',
  'neither-given-nor-member': 'midPoint does not give the role, and the account is not in the group.',
  'no-entrusted-group': 'The account has nothing to do with a group entrusted to midPoint.',
  'no-longer-in-midpoint': 'midPoint had it before, and has it no more. When it went is not known.',
  'not-an-account-of-midpoint': 'midPoint has no such account.',
  'person-not-active': 'The person is not active in midPoint, so the role gives nothing.',
  'role-not-given': 'midPoint does not give the person the role.',
  'state-as-in-midpoint': 'The account is enabled or disabled as midPoint recorded.',
  'account-disabled-not-observed': 'Whether the account is enabled was not observed.',
  'account-expiry-not-observed': 'The expiry of the account was not observed.',
  'ad-account-not-read': 'Something names this account, and it was not read itself.',
  'ad-dates-not-collected': 'No date of the accounts of this directory was read: the collection is off, the reading is from an older connector, or the account of the connector may not read them.',
  'age-not-observed': 'When the password was last changed was not observed. PostgreSQL does not say it.',
  'change-at-next-sign-in': 'The password must be changed at the next sign-in.',
  'changed-at-not-set': 'No password was ever set, so it has no age.',
  'expiry-not-required': 'No expiry is set, and the policy asks for none.',
  'k8s-references-unreadable': 'The list of the Secrets of this service account could not be read.',
  'k8s-secret-not-observed': 'The Secrets of Kubernetes are not read, so neither their expiry nor their age is known.',
  'k8s-service-account-not-read': 'Something names this service account, and it was not read itself.',
  'login-not-observed': 'Whether the role can log in was not observed.',
  'no-account-expiry': 'This kind of account has no expiry of its own.',
  'no-expiry': 'The account has no expiry, and the policy asks only for that of the password.',
  'not-expired': 'It has not expired, and it is not within the days of notice.',
  'password-existence-not-observed': 'Whether the role has a password at all was not observed.',
  'password-expiry-not-observed': 'The expiry of the password was not observed.',
  'pg-role-not-read': 'Something names this role, and it was not read itself.',
  'read-before-expiry': 'It passed its limit after it was read: the next reading can judge it.',
  'rotation-delegated': 'The system itself changes this password, so its age is not judged.',
  'smart-card-required': 'The account signs in with a smart card, so its password may not be in use.',
  'within-max-age': 'The password is not older than the policy allows.',
  'absence-not-established': 'It was not observed, and the reading does not establish that it is absent.',
  'account-disabled': 'The account is disabled.',
  'account-not-current': 'The observation of an account that may be the person\'s is not current.',
  'account-state-not-observed': 'Whether the account is enabled was not observed.',
  'accounts-not-completely-read': 'The accounts of this directory were not read completely.',
  admitted: 'It is among the approved members of the group.',
  'approval-withdrawn': 'Its approval is no longer in the declarations, so it is no longer expected. Nothing was read to say this.',
  'as-approved': 'It is as approved.',
  'association-ambiguous': 'The account could belong to more than one person.',
  'association-candidate': 'A rule suggests a person for the account. Nobody confirmed it.',
  'association-confirmed': 'A trusted rule leads the account to one person.',
  'association-evidence-contemporary': 'The evidence about the holder is current. That does not settle who the holder is.',
  'association-evidence-historical': 'The evidence about the holder is history: the account or the person is no longer observed.',
  'association-evidence-uncertain': 'The evidence about the holder has reservations.',
  'association-evidence-unknown': 'It is not known how old the evidence about the holder is.',
  'association-not-applicable': 'This is not an account of a person.',
  'association-not-settled': 'It is not settled which person the account belongs to.',
  'association-unresolved': 'The account does not lead to any person.',
  'association-unsupported': 'No rule can say whose account this is.',
  'authoritative-source-identity-conflict': 'The HR data come from another system than before.',
  'authoritative-source-identity-not-verified': 'That the HR data come from the expected system was not verified.',
  'authoritative-source-incomplete': 'The HR data were not read completely, so a person who is not in them may exist.',
  'binding-name-not-observed': 'The name of a binding in the same place was not observed: it could be this one.',
  'built-in-default': 'It is what the server itself gives everybody on a new database.',
  'candidate-rule': 'The rule that leads to the person only suggests: it confirms nothing.',
  'control-evaluable': 'The control could see again.',
  'coverage-complete-not-eligible': 'The reading completed, but it cannot establish that something is absent.',
  'coverage-failed': 'This part of the source could not be read.',
  'coverage-failed-run': 'The last discovery of this source failed, so it says nothing.',
  'coverage-never-attempted': 'No discovery ever tried to read this part of the source.',
  'coverage-not-fresh': 'The last reading of this part of the source is older than its freshness threshold.',
  'correlation-over-bound': 'Whose the accounts of this directory are was not determined: it exceeds a limit.',
  'coverage-not-recorded': 'This part of the source was never read.',
  'coverage-not-reported': 'It is not reported whether this part of the source was read.',
  'coverage-partial': 'This part of the source was read only in part.',
  'coverage-unsupported': 'The connector does not read this part of the source.',
  'cross-consistency-scope': 'The parts were not read at one consistent moment.',
  'cross-source-evidence-not-simultaneous': 'The sources were not read at the same moment.',
  'current-claimant-present': 'Another account that is observed now carries the same identifier.',
  'declared-non-human': 'The account is declared as not belonging to a person. That proves no compliance.',
  'declared-person-employed': 'The person whom the declarations name now for the role is employed.',
  'declared-personal': 'The declarations say that this is a person\'s role. Nobody verified it.',
  'declared-without-person': 'The account is declared as belonging to nobody.',
  'employment-status-not-recognized': 'The employment status in the HR data is not one the rule knows.',
  'evidence-not-fresh': 'The evidence is older than its freshness threshold.',
  'evidence-stale': 'The evidence is older than its freshness threshold.',
  'fact-not-observed': 'A fact the rule needs was not observed.',
  'grant-not-resolved': 'A grant whose object or grantee is not known could be this one.',
  'grantor-or-owner-not-observed': 'Who gave this, or who owns the object, was not observed.',
  'held-by-a-person': 'It is settled which person the account belongs to.',
  'identifiers-disagree': 'The identifiers of the account point to different people.',
  'identity-not-recently-confirmed': 'That this is the expected system was not confirmed recently.',
  'leads-to-a-person-unconfirmed': 'Its number is that of a person in the HR data. Nobody has confirmed that the account is theirs.',
  'login-not-allowed': 'The role cannot log in itself. A member may still be able to take it.',
  'incompatible-group-not-current': 'A group of the pair was not observed now.',
  'is-a-member': 'It is a member of the group, directly or through other groups.',
  'judged-as-observed': 'A binding with this name is there, and it is not as approved. That binding has a finding of its own.',
  'membership-over-bound': 'The questions about the members of this group exceed a limit.',
  'member-not-current': 'The observation of the member is not current.',
  'member-not-observed': 'A member of the group was not observed.',
  'membership-not-established': 'It is not established whether the account is a member.',
  'membership-not-resolved': 'A membership whose role or member is not known could be this one.',
  'negative-observation-not-proof-of-deletion': 'Not being observed any more does not prove that it was deleted.',
  'negative-observation-stale': 'The reading that no longer has it is itself old.',
  'no-account-leads-to-a-person': 'No account of this directory leads to a person. The attribute that is read may be the wrong one.',
  'no-authoritative-identity-source': 'No source of people is configured.',
  'no-identifier': 'The account carries no identifier.',
  'no-identifier-evidence': 'Nothing that is read can carry an identifier of a person here.',
  'no-configured-subtree': 'No part of this directory is configured to be read.',
  'no-membership-evaluator': 'Nothing here can establish memberships of this source yet.',
  'no-owner-required': 'The rule asks for no owner here.',
  'no-person-in-hr': 'The HR data were read and hold nobody, so nobody is called missing.',
  'no-person-identifier': 'The account carries no identifier of a person.',
  'no-rule-enabled': 'No rule that reads the identifiers of the accounts is switched on.',
  'not-a-member': 'It is not a member of the group, directly or through other groups.',
  'not-associated-with-a-person': 'A group is not associated with a person.',
  'not-correlated': 'The account was not matched with the people.',
  'not-in-complete-reading': 'A complete reading no longer has it.',
  'not-in-both-groups': 'The person is not in both groups.',
  'object-name-not-observed': 'The name of an object in the same place was not observed: it could be this one.',
  'object-not-current': 'The observation of the PostgreSQL object is not current.',
  'object-not-evaluated': 'It is not among the objects evaluated: its source is no longer declared, no longer has it, or exceeded a limit.',
  'source-over-bound': 'The source was left out: what is read exceeds a limit.',
  'observation-not-current': 'The observation is not current.',
  'outside-observed-scope': 'It is outside the scope that is read.',
  'owner-employed': 'The declared owner is employed.',
  'owner-not-current': 'The HR record of the declared owner is not current.',
  'owner-not-observed': 'Who owns the PostgreSQL object was not observed.',
  'owner-privilege': 'The role owns the object, so these are its own privileges and not a grant. Whether it should own the object is not judged.',
  'pair-withdrawn': 'The pair is no longer in the declarations, so it is no longer judged. Nothing was read to say this.',
  'people-not-completely-read': 'The HR data were not read completely, so nobody can be called missing.',
  'person-employed': 'The person is employed.',
  'person-not-current': 'The HR record of the person is not current.',
  'principal-source-identity-conflict': 'The accounts come from another directory than before.',
  'privileged-group-not-current': 'The observation of the privileged group is not current.',
  'privilege-not-recognized': 'It gives a privilege that this rule does not know, and that nobody can approve yet.',
  'reference-not-current': 'What the row of the server refers to was not read together with it.',
  'references-unknown-identity': 'The account names a person who is not in the HR data.',
  'retired-claimant-present': 'An account that is no longer observed carried the same identifier.',
  'role-not-current': 'The observation of a PostgreSQL role is not current.',
  'rule-disabled': 'The declarations switch this rule off, so the finding is no longer evaluated. That does not mean that it was solved.',
  'rules-disagree': 'Two rules lead the account to different people.',
  'service-use-not-observed': 'Whether the account is used by a service was not observed.',
  'shared-identifier': 'More than one account carries the same identifier.',
  'subjects-not-all-observed': 'Not every subject of the binding was read by the same run.',
  'trusted-binding': 'A trusted rule leads the account to the person.',
  'trusted-binding-without-identifier': 'A trusted rule exists, but the account carries no identifier for it.',
};

/** A reason of the rules, or of the access evaluator that rule G04 asks. */
export function reasonMeaning(code: string): string | null {
  return Object.hasOwn(REASON_TEXT, code) ? REASON_TEXT[code] : codeMeaning(code);
}

/** What stands before the related object: a member is in a group, but a person is judged for a pair of them, and an approval is for one. */
export function relatedText(object: ObjectRef, related: ObjectRef): string {
  return related.type === 'governance.incompatible-groups' || related.type === 'credential-axis' || isApproval(object.type) ? 'for' : 'in';
}

/**
 * Whether the list has an entry for several pairs of groups at once (G07): then it is shorter than the count although nothing
 * is missing. The pair itself, when a group of it was not observed, is an object of its own, and so is a group of it, when
 * accounts that may be anybody's leave it open.
 */
function standsForSeveral(n: NotEvaluableObject): boolean {
  return n.rule === 'G07' && n.related === null && !/^governance\.incompatible-groups?$/.test(n.object.type);
}

const objectsOf = (n: NotEvaluableObject): number => n.count ?? 1;

/** How many objects the list stands for, at least: only an entry of G08, G09 or G10 says for how many. */
function listedObjects(d: EvaluationDocument): number {
  return d.notEvaluable.reduce((sum, n) => sum + objectsOf(n), 0);
}

/**
 * Why the list of what could not be evaluated is shorter than the count, and whether something is missing from it. null: it has
 * one entry for each object.
 */
export function listingGap(d: EvaluationDocument): { complete: boolean; text: string } | null {
  const total = d.evaluation?.objectsNotEvaluable ?? 0;
  const entries = d.notEvaluable.length;
  if (d.notEvaluableComplete && entries >= total) {
    return null;
  }
  const listed = listedObjects(d);
  const elsewhere = 'missing from this page, not from the evaluation.';
  if (d.notEvaluable.some(standsForSeveral)) {
    return {
      complete: false,
      text:
        `The evaluation counts ${total}, and ${entries} entries are listed${listed > entries ? `, which stand for at least ${listed}` : ''}. ` +
        `One entry of G07 can stand for several pairs of groups. Others may be ${elsewhere}`,
    };
  }
  if (listed === entries) {
    return { complete: false, text: `${entries} of ${total} are listed. The others are ${elsewhere}` };
  }
  return listed === total
    ? { complete: true, text: `The ${plural(entries, 'entry', 'entries')} listed stand for all ${total} objects.` }
    : { complete: false, text: `The ${plural(entries, 'entry', 'entries')} listed stand for ${listed} of ${total} objects. The others are ${elsewhere}` };
}

/** Whether the state and the change of a finding say opposite things. The page must not choose the better one. */
export function contradictsItself(f: Finding): boolean {
  return (f.state === 'CLOSED') !== (f.change === 'CLOSED_COMPLIANT' || f.change === 'CLOSED_ABSENT');
}

/** The same for a whole finding: what the latest evaluation says and the last entry of the history have to agree as well. */
export function findingContradictsItself({ finding: f, history }: FindingDocument): boolean {
  const seen = f.change === 'OPENED' || f.change === 'UNCHANGED' || f.change === 'CHANGED';
  const known = Object.hasOwn(CHANGE_TEXT, f.change);
  return (
    contradictsItself(f) ||
    (f.latest !== null && f.latest.change !== f.change) ||
    (known && (f.latest === null) !== seen) ||
    (history.length > 0 && history[0].change !== f.change)
  );
}

/** Whether the counts of an evaluation and what it lists disagree, so that its counts prove nothing. */
export function evaluationContradictsItself(d: EvaluationDocument): boolean {
  const e = d.evaluation;
  if (e === null) {
    return d.controls.length > 0 || d.notEvaluable.length > 0;
  }
  const blindObjects = d.controls.reduce((n, c) => n + (c.outcomes['NOT_EVALUABLE'] ?? 0), 0);
  return (
    d.controls.length !== e.controls ||
    d.controls.filter((c) => !c.evaluable).length !== e.controlsNotEvaluable ||
    d.controls.filter((c) => c.enabled === false).length !== (e.controlsDisabled ?? 0) ||
    d.controls.some((c) => c.enabled === false && c.evaluable) ||
    blindObjects > e.objectsNotEvaluable ||
    d.notEvaluable.some((n) => n.count !== undefined && n.count < 2) ||
    (d.notEvaluableComplete ? d.notEvaluable.length !== e.objectsNotEvaluable : d.notEvaluable.length >= e.objectsNotEvaluable) ||
    listedObjects(d) > e.objectsNotEvaluable
  );
}

/** Whether anything was left out of the judgement, so that no silence of this evaluation is health. */
export function isBlind(e: EvaluationSummary): boolean {
  return e.controls === 0 || e.controlsNotEvaluable > 0 || e.objectsNotEvaluable > 0;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** What the latest evaluation could not judge. Always said with "no finding": silence is not health. */
export function blindSpots(e: EvaluationSummary): string {
  if (e.controls === 0) {
    return 'This evaluation ran no control: nothing is known about compliance.';
  }
  if (e.controlsNotEvaluable === 0 && e.objectsNotEvaluable === 0) {
    return `Each of the ${plural(e.controls, 'control')} could be evaluated, on every object.`;
  }
  const off = e.controlsDisabled ?? 0;
  return (
    `${e.controlsNotEvaluable} of ${plural(e.controls, 'control')} and ${plural(e.objectsNotEvaluable, 'object')} ` +
    'could not be evaluated: nothing is known about their compliance.' +
    (off > 0 ? ` Of these controls, ${off} ${off === 1 ? 'is' : 'are'} switched off in the declarations.` : '')
  );
}
