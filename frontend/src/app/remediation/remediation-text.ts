import { textOf } from '../governance/governance-text';
import { Conclusion, PermissionQuestion, RemediationDetail, RemediationSummary, Verification } from './remediation.models';

/** How a correction stands. The tones and their borders are those of the access answers (M2-12). */
export interface Standing {
  tone: 'confirmed' | 'denied' | 'potential' | 'unknown' | 'unrecognised';
  symbol: string;
  title: string;
  explanation: string;
}

const CONCLUSIONS: Readonly<Record<string, Standing>> = {
  VERIFIED: {
    tone: 'confirmed', symbol: '✓', title: 'Verified: the access is gone',
    explanation:
      'New evidence shows that the binding is not there, that no other one replaced it, and that the cluster denies every permission it gave. ' +
      'This is true for the time of the evidence and for this role in this namespace. It says nothing about other access.',
  },
  NOT_SATISFIED: {
    tone: 'denied', symbol: '✕', title: 'Not corrected',
    explanation: 'New evidence contradicts at least one condition: the binding is still there, it was made again, or the access remains. See below which.',
  },
  PARTIALLY_VERIFIED: {
    tone: 'unknown', symbol: '?', title: 'Only partly verified: this is not a success',
    explanation: 'The binding is not there any more. Whether the access is gone, or was given again, is not fully known. See below what is missing.',
  },
  UNKNOWN: {
    tone: 'unknown', symbol: '?', title: 'Result not known',
    explanation: 'There was not enough new evidence to say whether the binding is gone. This is neither a success nor a failure.',
  },
  NOT_CHANGED: {
    tone: 'potential', symbol: '–', title: 'Ended without a change',
    explanation: 'The operation is over and the authority reports no deletion. The finding is still to be corrected.',
  },
  NOT_ACCEPTED: {
    tone: 'potential', symbol: '–', title: 'Not accepted by the authority',
    explanation: 'The approval authority refused the proposal, so nobody could approve it. The finding is still to be corrected.',
  },
};

const PARTLY_LEFT = 'The binding is not there any more, but some of the access is left: see below what gives it.';

/** What the authority says of an open operation. */
const WITH_AUTHORITY: Readonly<Record<string, { title: string; explanation: string }>> = {
  AWAITING_REQUESTER: { title: 'Waiting for who proposed it', explanation: 'Whoever proposed it confirms it on the pages of the authority.' },
  PENDING_APPROVAL: { title: 'Waiting for another person', explanation: 'Someone else reads the document on the pages of the authority and approves or rejects it. The authority refuses an approval unless the accounts of both are declared in its configuration, as two different people. It says so on its own pages only: this one goes on waiting.' },
  APPROVED: { title: 'Approved, not executed yet', explanation: 'The executor has not started. Nothing is deleted yet, as far as is known. Nor does it start if the authority no longer has the accounts of both declared as two different people. This page cannot tell.' },
  EXECUTING: { title: 'Execution started, outcome not known', explanation: 'The binding may already be deleted or not.' },
};

const UNRECOGNISED = (s: RemediationSummary): Standing => ({
  tone: 'unrecognised', symbol: '!', title: 'State not recognised',
  explanation: `The core reported state ${s.state}, conclusion ${s.conclusion}, authority ${s.authorityState}, outcome ${s.outcome}. The console cannot interpret this combination: conclude nothing from it.`,
});

/** Outcomes after which something may have changed: they contradict "not changed". */
const MAY_HAVE_CHANGED: ReadonlySet<string> = new Set(['APPLIED', 'FOUND_ABSENT', 'UNKNOWN']);

/**
 * The words for where a correction stands. The executor's report is never put in the place of a result, and a combination the
 * format does not have is not read as the nearest known one.
 */
export function standing(s: RemediationSummary): Standing {
  if ((s.state === 'CLOSED') !== (s.conclusion !== null)) {
    return UNRECOGNISED(s);
  }
  if (s.conclusion !== null) {
    const contradictory = (s.conclusion === 'NOT_CHANGED' || s.conclusion === 'NOT_ACCEPTED') && MAY_HAVE_CHANGED.has(s.outcome ?? '');
    return Object.hasOwn(CONCLUSIONS, s.conclusion) && !contradictory ? CONCLUSIONS[s.conclusion] : UNRECOGNISED(s);
  }
  const open = (title: string, explanation: string): Standing => ({ tone: 'potential', symbol: '…', title, explanation });
  switch (s.state) {
    case 'PROPOSED':
      return open('Proposed, not with the authority yet', 'The core is sending it to the approval authority. Nothing can be approved or deleted before that.');
    case 'SUBMITTED': {
      if (s.authorityState === null) {
        return open('With the authority', 'The authority has the proposal. How it stands there was not read yet.');
      }
      const known = Object.hasOwn(WITH_AUTHORITY, s.authorityState) ? WITH_AUTHORITY[s.authorityState] : null;
      return known === null ? UNRECOGNISED(s) : open(known.title, known.explanation);
    }
    case 'VERIFYING':
      return open(
        'Executed, not verified yet',
        'What the executor reports is not the result. A new discovery of the cluster, and the access verifier where it is used, have to run first.',
      );
    default:
      return UNRECOGNISED(s);
  }
}

const CONTRADICTED_BY_ITS_PARTS: Standing = {
  tone: 'unrecognised', symbol: '!', title: 'The answer contradicts itself',
  explanation: 'How the correction stands and what it is said to rest on do not agree. The parts are shown below as they arrived: conclude nothing from them.',
};

/** What the three conditions amount to, by the rule of the core (ADR-054). */
function fromConditions({ conditions: c }: Verification): Conclusion {
  const all = [c.bindingAbsent, c.notRecreated, c.accessRemoved];
  if (all.includes('VIOLATED')) {
    return 'NOT_SATISFIED';
  }
  return all.every((s) => s === 'SATISFIED') ? 'VERIFIED' : c.bindingAbsent === 'SATISFIED' ? 'PARTIALLY_VERIFIED' : 'UNKNOWN';
}

/** Whether a time is not before the one from which the evidence counts. */
const later = (v: Verification, time: string | undefined) => time !== undefined && Date.parse(time) >= Date.parse(v.countsFrom);

/** The verifier has a clock of its own, and the core hands over the questions only after `countsFrom`: an earlier time is worth a word, no more. */
export const verifierClockBehind = (v: Verification) => v.reviewAskedAt !== undefined && !later(v, v.reviewAskedAt);

/** Whether every question was asked and denied, a complete later discovery was used, and nothing is left open. */
function provesRemoval(v: Verification, questions: readonly PermissionQuestion[]): boolean {
  return (
    v.questions > 0 && v.denied === v.questions && v.allowed === 0 && v.unanswered === 0 && v.gaps.length === 0 && !v.stillGivenBy &&
    questions.length === v.questions && questions.every((p) => p.allowed === 'DENIED') && v.observationComplete === true && later(v, v.observationStartedAt) &&
    v.reviewAskedAt !== undefined
  );
}

/** As `standing`, for an answer that also has the course and the evidence: a result they do not bear out is not shown as one. */
export function standingOf(d: RemediationDetail): Standing {
  const { state, conclusion, outcome, authorityState } = d.summary;
  const last = d.events.at(-1);
  if (last?.state !== state || last.conclusion !== conclusion || last.outcome !== outcome || last.authorityState !== authorityState) {
    return CONTRADICTED_BY_ITS_PARTS;
  }
  const stands = standing(d.summary);
  const verified = conclusion !== null && conclusion !== 'NOT_CHANGED' && conclusion !== 'NOT_ACCEPTED';
  if (stands.tone === 'unrecognised' || !verified) {
    return stands;
  }
  const v = last.verification;
  const borneOut = v !== null && fromConditions(v) === conclusion && (conclusion !== 'VERIFIED' || provesRemoval(v, d.questions));
  if (!borneOut) {
    return CONTRADICTED_BY_ITS_PARTS;
  }
  return conclusion === 'PARTIALLY_VERIFIED' && v.stillGivenBy ? { ...stands, explanation: PARTLY_LEFT } : stands;
}

const OUTCOME_TEXT: Readonly<Record<string, string>> = {
  APPLIED: 'The cluster accepted the deletion',
  FOUND_ABSENT: 'The binding was not there. That does not say that this operation removed it',
  PRECONDITION_CHANGED: 'The binding was no longer the approved one, so nothing was changed',
  REFUSED: 'The rules of the executor forbid this target, so nothing was changed',
  NOT_APPLIED: 'The binding is still there and nothing was changed. Another attempt may follow',
  UNKNOWN: 'The executor cannot tell whether it was deleted',
};
export const outcomeText = (outcome: string) => textOf(OUTCOME_TEXT, outcome);

const AUTHORITY_TEXT: Readonly<Record<string, string>> = {
  AWAITING_REQUESTER: 'waiting for who proposed it',
  PENDING_APPROVAL: 'waiting for another person',
  APPROVED: 'approved',
  EXECUTING: 'execution started, outcome not known',
  CONCLUDED: 'execution concluded',
  REJECTED: 'rejected',
  WITHDRAWN: 'withdrawn by who proposed it',
  REVOKED: 'approval revoked',
  EXPIRED: 'expired',
  ATTEMPTS_EXHAUSTED: 'no attempts left',
};
export const authorityText = (state: string) => textOf(AUTHORITY_TEXT, state);

/** Details with which the core says that the authority contradicts it. The correction stays open, and a person has to look. */
const CONTRADICTIONS: ReadonlySet<string> = new Set(['unknown-to-authority', 'other-document', 'unexpected-state', 'unexpected-outcome']);
export const isContradiction = (detail: string | null) => detail !== null && CONTRADICTIONS.has(detail);

const DETAIL_TEXT: Readonly<Record<string, string>> = {
  'unknown-to-authority': 'The authority does not know this operation, although the core sent it.',
  'other-document': 'The authority holds another document than the core sent.',
  'unexpected-state': 'The authority reports a state the core does not know.',
  'unexpected-outcome': 'The authority reports an outcome that does not fit.',
  'timed-out': 'The time for the verification ended. The conclusion uses the evidence there was.',
};
export const detailText = (detail: string) => textOf(DETAIL_TEXT, detail);

const STATUS_TEXT: Readonly<Record<string, string>> = { SATISFIED: 'Yes', VIOLATED: 'No', UNDETERMINED: 'Not known' };
export const statusText = (status: string) => textOf(STATUS_TEXT, status);

const GAP_TEXT: Readonly<Record<string, string>> = {
  NAMED_ACCESS_LEFT:
    'Another binding still gives part of the role, on objects by name. The questions name no object, so the cluster denies them although that access is left.',
  OTHER_BINDINGS_UNKNOWN: 'What the other bindings give was not completely read, so one of them may still give part of the access on objects by name.',
  WILDCARD: 'A rule of the role has a wildcard: it also covers names that nobody can list.',
  TOO_MANY: 'The role has more than 50 permissions, and not all were asked about.',
  NOT_EXPRESSIBLE: 'The role has a value that cannot be asked about.',
  NOTHING_TO_ASK: 'The role gives nothing inside a namespace, so there was nothing to ask.',
  RULES_UNKNOWN: 'The rules of the role were not completely observed.',
  RULES_CHANGED: 'The rules of the role are not the same any more.',
};
export const gapText = (gap: string) => textOf(GAP_TEXT, gap);

const ANSWER_TEXT: Readonly<Record<string, string>> = { ALLOWED: 'Still allowed', DENIED: 'Denied', UNKNOWN: 'No answer' };
export const answerText = (answer: string | null) => (answer === null ? 'Not asked' : textOf(ANSWER_TEXT, answer));

export const STATE_TEXT: Readonly<Record<string, string>> = {
  PROPOSED: 'Proposed',
  SUBMITTED: 'With the authority',
  VERIFYING: 'Executed, to be verified',
  CLOSED: 'Ended',
};
