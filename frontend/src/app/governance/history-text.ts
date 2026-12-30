import { ApiProblem } from '../identity/identity-api';
import { PastEvaluation } from './history.models';
import { blindSpots, isBlind } from './governance-text';
import { GOVERNANCE_ERRORS } from './governance-ui';

export const PAST_TITLES: Partial<Record<ApiProblem, string>> = {
  'not-found': 'No evaluation has this number (404)',
  'evaluation-refused': 'Recorded by an older version (422)',
};

export const PAST_ERRORS: Partial<Record<ApiProblem, string>> = {
  ...GOVERNANCE_ERRORS,
  'not-found': 'Nothing was recorded with it. An attempt that was refused, or failed, has no number.',
  'evaluation-refused': 'It was recorded without the outcome of its controls, so it cannot be shown whole, now or later. Its number and time are in the list.',
};

/** How an attempt ended. Only the first is a success, and the last may be anything: nobody knows. */
export const ATTEMPT_TEXT: Readonly<Record<string, string>> = {
  RECORDED: 'Recorded',
  REFUSED: 'Refused: no evaluation was recorded',
  FAILED: 'Failed: no evaluation was recorded',
  OUTCOME_NOT_RECORDED: 'Outcome not recorded',
};

const ATTEMPT_MEANING: Readonly<Record<string, string>> = {
  'another-evaluation-is-running': 'Another evaluation was running. Only one runs at a time.',
  'clock-is-behind-the-last-evaluation': 'The clock of the machine was behind the evaluation before it.',
  'database-error': 'The database did not answer, or refused a statement.',
  'declarations-file-not-configured': 'No file of declarations was configured.',
  'declarations-invalid': 'The file of declarations is not valid. The output of the command says where.',
  'declarations-not-readable': 'The file of declarations could not be read.',
  'declared-source-of-another-kind': 'The declarations name a source that is of another kind.',
  'declared-source-unknown': 'The declarations name a source that is not configured.',
  'last-evaluation-was-altered': 'What was stored of the evaluation before it no longer matches its digest: somebody or something changed it.',
  'people-source-is-not-the-authoritative-source': 'The declarations and the configuration name different sources of the people.',
  'unexpected-error': 'An error that the core does not explain. The output of the command can say more.',
  'bound:max-evaluation-time': 'It took longer than the time configured for it.',
  'bound:time-limit': 'It took longer than the time configured for it.',
  'bound:unknown-source': 'A source that the declarations name is not configured and was never read.',
};

/** What a reason means, or null: then the code stands alone. */
export function attemptReason(code: string): string | null {
  if (Object.hasOwn(ATTEMPT_MEANING, code)) {
    return ATTEMPT_MEANING[code];
  }
  return code.startsWith('bound:') ? 'There was more to evaluate than the limits of this installation allow.'
    : code.startsWith('configuration:') ? 'The configuration of the identities does not fit the sources.'
    : null;
}

/** Said of every attempt without an outcome: a failure is one of the three, when the database stopped before it could be written. */
export const NO_OUTCOME = 'It is still running, it was stopped, or it failed and that could not be written: the ledger cannot tell which.';

/** What is not among the attempts: said wherever they are, so that a silence is not taken for "nothing went wrong". */
export const NO_TRACE =
  'An evaluation that never started leaves no attempt here: the program that repeats it was stopped, its configuration did not let it start, or the database did not answer.';

export function isKnownState(state: string): boolean {
  return Object.hasOwn(ATTEMPT_TEXT, state);
}

/** What an evaluation of the list could not judge, and whether that has to stand out. The core has no counts for one it cannot read. */
export function pastBlindSpots(e: PastEvaluation): { text: string; blind: boolean } {
  if (e.controls === null || e.controlsNotEvaluable === null || e.objectsNotEvaluable === null) {
    return { text: 'Recorded by an older version: how much it could not judge is not known, and it cannot be opened.', blind: true };
  }
  const summary = {
    sequence: e.sequence, evaluatedAt: e.evaluatedAt, controls: e.controls, controlsNotEvaluable: e.controlsNotEvaluable,
    controlsDisabled: e.controlsDisabled ?? 0, objectsNotEvaluable: e.objectsNotEvaluable, openFindings: e.openFindings, sourcesChangedSince: [],
  };
  return { text: blindSpots(summary), blind: isBlind(summary) };
}
