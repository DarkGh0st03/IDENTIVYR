import { textOf } from '../governance/governance-text';
import { Checkpoint, LedgerVerification } from './audit.models';

const OUTCOME_TEXT: Readonly<Record<string, string>> = { SUCCESS: 'Done', DENIED: 'Refused', FAILURE: 'Did not complete' };
/** A check that was made to the end and found something wrong: "did not complete" would hide the news. */
const FOUND_TEXT: Readonly<Record<string, string>> = {
  'ledger.compared': 'Differs from what the authority keeps',
  'idp.events_collected': 'Collected, some may be missing',
};
export function outcomeText(outcome: string, eventType = '', payload = ''): string {
  if (outcome === 'FAILURE' && Object.hasOwn(FOUND_TEXT, eventType)) return FOUND_TEXT[eventType];
  // Made to the end, but with nothing to compare: "done" would read as "the same".
  if (outcome === 'SUCCESS' && eventType === 'ledger.compared' && payload.includes('"result":"NOTHING_TO_COMPARE"')) return 'Nothing to compare';
  return textOf(OUTCOME_TEXT, outcome);
}

/** A step can be recorded without anything having succeeded: that an evaluation began, or that a correction did not hold. */
const STEP_TEXT: Readonly<Record<string, string>> = { SUCCESS: 'Step recorded', DENIED: 'Refused', FAILURE: 'Did not complete' };
export const stepText = (outcome: string) => textOf(STEP_TEXT, outcome);

const ACTOR_TEXT: Readonly<Record<string, string>> = { HUMAN: 'Person', NON_HUMAN: 'Workload', SYSTEM: 'IDENTIVYR itself' };
export const actorText = (type: string) => textOf(ACTOR_TEXT, type);

const FINDING_TEXT: Readonly<Record<string, string>> = {
  HASH_MISMATCH: 'The content of the event was changed',
  BROKEN_LINK: 'The event does not follow the one before it',
  SEQUENCE_GAP: 'Events are missing before this number',
  UNSUPPORTED_HASH_VERSION: 'The event uses a hash this core cannot check',
  HEAD_MISMATCH: 'The recorded end of the ledger is not its last event: events were added or deleted at the end',
  CHECKPOINT_MISMATCH: 'The event is not the one in the checkpoint: the ledger was rewritten',
  CHECKPOINT_BEYOND_HEAD: 'The ledger ends before the checkpoint: its newest events were deleted',
  CHECKPOINT_NOT_FOUND: 'No event has the number of the checkpoint',
  MALFORMED_RECORD: 'The event cannot be read completely',
};
export const findingText = (kind: string) => textOf(FINDING_TEXT, kind);

export interface ChainVerdict {
  tone: 'confirmed' | 'denied' | 'unrecognised';
  symbol: string;
  title: string;
  explanation: string;
}

/**
 * The words for a verification. An intact chain is never worded as true events, and an answer that contradicts itself, or that
 * leaves out the checkpoint that was asked for, is not read as intact.
 */
export function chainVerdict(v: LedgerVerification, asked: Checkpoint | null): ChainVerdict {
  const clean =
    v.totalFindings === 0 && v.findings.length === 0 && v.headSequence === v.lastSequence && v.headHash === v.lastHash &&
    v.eventCount === v.lastSequence && (asked === null || asked.sequence < v.lastSequence || asked.hash === v.lastHash);
  if (v.status === 'VERIFIED' && clean && v.checkpoint === (asked === null ? 'NOT_PROVIDED' : 'MATCHED')) {
    return {
      tone: 'confirmed',
      symbol: '✓',
      title: asked === null ? 'The chain is intact, compared only with itself' : `The chain is intact and contains event ${asked.sequence} of your checkpoint`,
      explanation:
        'No recorded event was found changed, moved or missing. This does not mean that what the events say is true, or that every action was ' +
        'recorded: a compromised core can record false events in an intact chain.',
    };
  }
  if (v.status === 'FAILED' && !(v.totalFindings === 0 && v.findings.length === 0)) {
    return {
      tone: 'denied',
      symbol: '✕',
      title: asked === null ? 'The chain is not intact' : 'The chain is not intact, or it is not the one of your checkpoint',
      explanation:
        (asked === null ? '' : 'First compare the position you typed with your note. ') +
        'Do not rely on the events until the cause is known. Keep a copy of the database before anything is repaired.',
    };
  }
  return {
    tone: 'unrecognised',
    symbol: '!',
    title: 'Answer not recognised',
    explanation: `The core reported status ${v.status}, checkpoint ${v.checkpoint} and ${v.totalFindings} problems. These do not fit together or with the question: conclude nothing from it.`,
  };
}

/** The fields of a search, as the form names them. */
export const FIELD_TEXT = {
  recordClass: 'Records',
  eventType: 'Action',
  outcome: 'Outcome',
  actorId: 'By: identifier',
  targetType: 'On: kind',
  targetId: 'On: identifier',
  correlationId: 'Correlation',
  occurredFrom: 'From (UTC)',
  occurredBefore: 'Before (UTC)',
  objectSource: 'Looked at: source',
  objectType: 'Looked at: type',
  objectNativeId: 'Looked at: identifier in the source',
  objectIdentity: 'Looked at: person',
} as const;
