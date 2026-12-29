import { codeMeaning } from '../access/access-text';
import { Change, EvaluationDocument, EvaluationSummary, Finding, FindingDocument } from './governance.models';

/** Own keys only, so that a value such as "constructor" is never looked up. An unknown value is shown as it is. */
export function textOf(texts: Readonly<Record<string, string>>, value: string): string {
  return Object.hasOwn(texts, value) ? texts[value] : value;
}

export const RULE_TEXT: Readonly<Record<string, string>> = {
  G01: 'Account of a person who left',
  G02: 'Non-human identity without a valid owner',
  G03: 'Role binding that differs from its approval',
  G04: 'Privileged group member not admitted',
  G05: 'Control that cannot see',
};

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

/** A blind control that sees again (G05) is not a compliant object: what it saw is in its own findings. */
export function changeText(rule: string, change: string): string {
  return rule === 'G05' && change === 'CLOSED_COMPLIANT'
    ? 'The control could see again; what it saw is in its own findings'
    : textOf(CHANGE_TEXT, change);
}

export const KIND_TEXT: Readonly<Record<string, string>> = {
  'leaver-account': 'The account is enabled and its holder left',
  'no-valid-owner': 'No valid owner',
  'binding-divergence': 'The binding differs from its approval',
  'member-not-admitted': 'The member is not among those admitted to the group',
  'control-not-evaluable': 'The control could not be evaluated: it says nothing about compliance',
};

export const PROBLEM_TEXT: Readonly<Record<string, string>> = {
  NOT_DECLARED: 'no owner is declared',
  OWNER_TERMINATED: 'the declared owner left',
  NOT_APPROVED: 'nobody approved it',
  ROLE_DIFFERS: 'it grants another role',
  SUBJECT_ADDED: 'it has subjects that were not approved',
  SUBJECT_MISSING: 'it has fewer subjects than approved',
};

export const OUTCOME_TEXT: Readonly<Record<string, string>> = {
  COMPLIANT: 'Compliant',
  VIOLATION: 'Violation',
  NOT_EVALUABLE: 'Not evaluable',
  NOT_APPLICABLE: 'Not applicable',
  ABSENT: 'Not in the reading',
};

const REASON_TEXT: Readonly<Record<string, string>> = {
  'absence-not-established': 'It was not observed, and the reading does not establish that it is absent.',
  'account-disabled': 'The account is disabled.',
  'account-state-not-observed': 'Whether the account is enabled was not observed.',
  admitted: 'It is among the approved members of the group.',
  'as-approved': 'It is as approved.',
  'association-ambiguous': 'The account could belong to more than one person.',
  'association-evidence-contemporary': 'The evidence about the holder is current. That does not settle who the holder is.',
  'association-not-settled': 'It is not settled which person the account belongs to.',
  'association-unresolved': 'The account does not lead to any person.',
  'authoritative-source-identity-not-verified': 'That the HR data come from the expected system was not verified.',
  'control-evaluable': 'The control could see again.',
  'coverage-complete-not-eligible': 'The reading completed, but it cannot establish that something is absent.',
  'coverage-not-fresh': 'The last reading of this part of the source is older than its freshness threshold.',
  'coverage-not-recorded': 'This part of the source was never read.',
  'coverage-not-reported': 'It is not reported whether this part of the source was read.',
  'cross-consistency-scope': 'The parts were not read at one consistent moment.',
  'cross-source-evidence-not-simultaneous': 'The sources were not read at the same moment.',
  'declared-non-human': 'The account is declared as not belonging to a person. That proves no compliance.',
  'employment-status-not-recognized': 'The employment status in the HR data is not one the rule knows.',
  'evidence-not-fresh': 'The evidence is older than its freshness threshold.',
  'evidence-stale': 'The evidence is older than its freshness threshold.',
  'fact-not-observed': 'A fact the rule needs was not observed.',
  'identifiers-disagree': 'The identifiers of the account point to different people.',
  'identity-not-recently-confirmed': 'That this is the expected system was not confirmed recently.',
  'member-not-observed': 'A member of the group was not observed.',
  'membership-not-established': 'It is not established whether the account is a member.',
  'negative-observation-not-proof-of-deletion': 'Not being observed any more does not prove that it was deleted.',
  'negative-observation-stale': 'The reading that no longer has it is itself old.',
  'no-identifier': 'The account carries no identifier.',
  'no-configured-subtree': 'No part of this directory is configured to be read.',
  'no-membership-evaluator': 'Nothing here can establish memberships of this source yet.',
  'no-owner-required': 'The rule asks for no owner here.',
  'no-person-identifier': 'The account carries no identifier of a person.',
  'not-a-member': 'It is not a member of the group, directly or through other groups.',
  'not-correlated': 'The account was not matched with the people.',
  'not-in-complete-reading': 'A complete reading no longer has it.',
  'object-not-evaluated': 'It is not among the objects evaluated: its source is no longer declared, no longer has it, or exceeded a limit.',
  'observation-not-current': 'The observation is not current.',
  'outside-observed-scope': 'It is outside the scope that is read.',
  'owner-employed': 'The declared owner is employed.',
  'owner-not-current': 'The HR record of the declared owner is not current.',
  'person-employed': 'The person is employed.',
  'person-not-current': 'The HR record of the person is not current.',
  'privileged-group-not-current': 'The observation of the privileged group is not current.',
  'references-unknown-identity': 'The account names a person who is not in the HR data.',
  'rule-disabled': 'The declarations switch this rule off, so the finding is no longer evaluated. That does not mean that it was solved.',
  'shared-identifier': 'More than one account carries the same identifier.',
  'subjects-not-all-observed': 'Not every subject of the binding was read by the same run.',
};

/** A reason of the rules, or of the access evaluator that rule G04 asks. */
export function reasonMeaning(code: string): string | null {
  return Object.hasOwn(REASON_TEXT, code) ? REASON_TEXT[code] : codeMeaning(code);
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
    (d.notEvaluableComplete ? d.notEvaluable.length !== e.objectsNotEvaluable : d.notEvaluable.length >= e.objectsNotEvaluable)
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
