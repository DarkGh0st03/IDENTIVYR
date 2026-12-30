import { isCoded, isCount, isListOf, isMap, isObject, isRef, isStep, isText } from './access-api';
import { EntityRef } from './access.models';
import { MembershipReachEvaluation, MembershipReachQuestion, RoleReachEvaluation, RoleReachQuestion, StepsEvaluation, StepsQuestion } from './lists.models';

type Rec = Record<string, unknown>;
const isDoubt = (value: unknown) => value === null || isCoded(value);
const isMaybe = (value: unknown) => value === null || typeof value === 'boolean';
const some = (value: unknown) => (value as unknown[]).length > 0;
const isSome = (value: unknown, item: (v: unknown) => boolean) => isListOf(value, item) && some(value);

/** Confirmed on evidence of some currency, or not known, with no currency. Nothing else is in a list. */
const isCertainty = (value: Rec) =>
  value['outcome'] === 'CONFIRMED' ? value['currency'] === 'CONTEMPORARY' || value['currency'] === 'UNCERTAIN' : value['outcome'] === 'UNKNOWN' && value['currency'] === null;

/** The parts of every list: about whom and what was asked, and with everything the page always shows. */
function isList(value: Rec, asked: { domain: string; source: string; subject: object }): boolean {
  const { question, provenance, digests, why } = value;
  if (!isObject(question) || !isObject(question['subject'])) {
    return false;
  }
  const subject = question['subject'];
  const about = Object.entries(asked.subject);
  return (
    question['domain'] === asked.domain && question['source'] === asked.source && Object.keys(subject).length === about.length &&
    about.every(([key, v]) => subject[key] === v) &&
    isText(value['layer']) && typeof value['subjectObserved'] === 'boolean' && isListOf(why, isCoded) &&
    (value['complete'] === true ? !some(why) : value['complete'] === false && some(why)) &&
    isSome(value['limits'], isText) && isObject(digests) && isText(digests['question']) &&
    isObject(provenance) && ['evaluatedAt', 'configurationDigest', 'evaluator', 'evaluatorVersion'].every((key) => isText(provenance[key])) &&
    ['epochs', 'domain', 'assumptions'].every((key) => isMap(provenance[key]))
  );
}

const isHeld = (value: unknown) =>
  isObject(value) && isText(value['privilege']) && isCertainty(value) && isListOf(value['reasons'], isCoded) && (value['by'] === null || isText(value['by'])) &&
  isListOf(value['through'], isRef) && (value['grant'] === null || isRef(value['grant']));

const isRoleLine = (value: unknown) =>
  isObject(value) && isRef(value['object']) && (value['column'] === null || (isCount(value['column']) && value['column'] > 0)) && isText(value['partition']) &&
  (value['kind'] === null || isText(value['kind'])) && isListOf(value['privileges'], isHeld) &&
  // A line that names neither an owner nor a privilege would say nothing.
  (value['ownedAs'] === null ? some(value['privileges']) : isObject(value['ownedAs']) && isRef(value['ownedAs']['role']) && isDoubt(value['ownedAs']['doubt']));

const isEverywhere = (value: unknown) =>
  isObject(value) && isText(value['rule']) && isText(value['type']) && (value['privilege'] === null || isText(value['privilege'])) &&
  (value['outcome'] === 'CONFIRMED' ? value['doubt'] === null : value['outcome'] === 'UNKNOWN' && isCoded(value['doubt'])) && isListOf(value['through'], isRef) &&
  isSome(value['objects'], (o) => isObject(o) && isText(o['partition']) && ['objects', 'contemporary', 'uncertain', 'otherwise'].every((key) => isCount(o[key])));

const isRolePartition = (value: unknown) =>
  isObject(value) && isText(value['partition']) && isText(value['type']) && ['objects', 'listed', 'unreadable', 'notEvaluated'].every((key) => isCount(value[key])) &&
  isListOf(value['why'], (w) => isObject(w) && isCoded(w['reason']) && isListOf(w['privileges'], isText)) &&
  // What was not read or not examined is said, or the rest of the partition would look like "not held".
  ((value['unreadable'] === 0 && value['notEvaluated'] === 0) || some(value['why']));

/**
 * Whether an answer about what a role has can be shown: about the role and the part asked about, its numbers as its lines say, and not
 * complete while a part of it says that something is open, or without a boundary.
 */
export function isRoleReach(value: unknown, asked: RoleReachQuestion): value is RoleReachEvaluation {
  if (
    !isObject(value) || value['format'] !== 'role-reach-evaluation/1' || !isList(value, asked) || (value['question'] as Rec)['within'] !== asked.within ||
    !isMaybe(value['superuser']) || !isListOf(value['lines'], isRoleLine) || !isListOf(value['everywhere'], isEverywhere) ||
    !isListOf(value['partitions'], isRolePartition) ||
    !isListOf(value['otherRoles'], (o) => isObject(o) && (o['role'] === null ? isCoded(o['doubt']) : isRef(o['role']) && isDoubt(o['doubt'])) && isMaybe(o['superuser']))
  ) {
    return false;
  }
  const { lines, partitions, complete, everywhere } = value as unknown as RoleReachEvaluation;
  const listed = new Map<string, Set<string>>();
  lines.forEach((l) => listed.set(l.partition, (listed.get(l.partition) ?? new Set()).add(`${l.object.type} ${l.object.nativeId}`)));
  return (
    partitions.every((p) => p.listed === (listed.get(p.partition)?.size ?? 0) && p.listed <= p.objects) &&
    [...listed.keys()].every((name) => partitions.some((p) => p.partition === name)) &&
    (!complete || (asked.within !== null && partitions.every((p) => p.why.length === 0) && everywhere.every((e) => e.doubt === null)))
  );
}

const HOW = ['direct', 'primary-group', 'nested'];

/** The same for the groups of a principal. It never says that nothing is missing, and always that nobody saw what the groups permit. */
export function isMembershipReach(value: unknown, asked: MembershipReachQuestion): value is MembershipReachEvaluation {
  if (
    !isObject(value) || value['format'] !== 'membership-reach-evaluation/1' || !isList(value, asked) || (value['question'] as Rec)['within'] !== null ||
    value['elsewhere'] !== 'not-observed' || value['complete'] !== false ||
    !isListOf(value['lines'], (l) =>
      isObject(l) && isRef(l['group']) && HOW.includes(l['how'] as string) && isCertainty(l) && isListOf(l['reasons'], isCoded) && isListOf(l['through'], isRef) &&
      some(l['through']) === (l['how'] === 'nested'))
  ) {
    return false;
  }
  const groups = value['groups'];
  if (
    !isObject(groups) || !isCount(groups['known']) || !isCount(groups['undecided']) || typeof groups['onlyCounted'] !== 'boolean' || !isListOf(groups['undecidedGroups'], isRef) ||
    !isListOf(groups['causes'], (c) => isObject(c) && isCoded(c['reason']) && isCount(c['groups']) && c['groups'] > 0)
  ) {
    return false;
  }
  const { undecided, onlyCounted, undecidedGroups, causes } = groups as unknown as MembershipReachEvaluation['groups'];
  const named = new Set(undecidedGroups.map((g) => g.nativeId));
  const { lines } = value as unknown as MembershipReachEvaluation;
  return (
    undecidedGroups.length === (onlyCounted ? 0 : undecided) && !(onlyCounted && undecided === 0) && causes.every((c) => c.groups <= undecided) &&
    lines.every((l) => onlyCounted || named.has(l.group.nativeId) === (l.outcome === 'UNKNOWN'))
  );
}

const sameRef = (a: EntityRef, b: EntityRef) => a.source === b.source && a.type === b.type && a.nativeId === b.nativeId;

const isStepLine = (value: unknown) =>
  isObject(value) && value['outcome'] === 'POTENTIAL' && (value['before'] === null || isCount(value['before'])) && isCount(value['length']) && isText(value['step']) &&
  isSome(value['path'], isStep) && isSome(value['residualConditions'], isCoded);

/** A line starts from the subject, or from one that is before it in the list and has one step less. A loop is not a chain. */
const isChained = (lines: { before: number | null; length: number }[], maxLength: unknown) =>
  isCount(maxLength) && lines.every((l, i) => l.length <= maxLength && (l.before === null ? l.length === 1 : l.before < i && l.length === lines[l.before].length + 1));

const isAccountStep = (value: unknown) =>
  isStepLine(value) && isObject(value) && isText(value['by']) && ['TOKEN', 'IMPERSONATION'].includes(value['as'] as string) && isText(value['namespace']) &&
  (value['account'] === null || isText(value['account'])) && isCount(value['observed']) && isCount(value['onlyNamed']) && isListOf(value['gaps'], isCoded);

const isRoleStep = (value: unknown) => isStepLine(value) && isObject(value) && isRef(value['by']) && isRef(value['role']) && isMaybe(value['superuser']);

const isUndecided = (value: unknown) =>
  isObject(value) && isText(value['step']) && isCount(value['by']) && value['by'] > 0 && isSome(value['reasons'], isCoded) &&
  ('role' in value ? value['role'] === null || isRef(value['role']) : isText(value['namespace']) && (value['account'] === null || isText(value['account'])));

/**
 * Whether an answer about whom an identity could become can be shown: every line is only possible, says what is open, and continues the
 * line that it names, taken by whom that line leads to. A chain that does not hold together would name a way that nobody computed.
 */
export function isSteps(value: unknown, asked: StepsQuestion): value is StepsEvaluation {
  if (
    !isObject(value) || value['format'] !== 'access-steps-evaluation/1' || !isList(value, asked) || !isSome(value['notSought'], isText) ||
    !isListOf(value['undecided'], isUndecided) || (value['complete'] === true && some(value['undecided']))
  ) {
    return false;
  }
  if (asked.subject.kind === 'user') {
    if (!isListOf(value['lines'], isAccountStep) || !(value['undecided'] as Rec[]).every((u) => 'namespace' in u)) {
      return false;
    }
    const lines = value['lines'] as { before: number | null; length: number; by: string; namespace: string; account: string | null }[];
    const name = asked.subject.name;
    return isChained(lines, value['maxLength']) && lines.every((l) => {
      const from = l.before === null ? null : lines[l.before];
      const start = from === null ? '' : `system:serviceaccount:${from.namespace}:`;
      return from === null ? l.by === name : from.account === null ? l.by.startsWith(start) : l.by === start + from.account;
    });
  }
  if (
    !isListOf(value['lines'], isRoleStep) || !(value['undecided'] as Rec[]).every((u) => 'role' in u) || !isMaybe(value['superuser']) || !isMaybe(value['canLogin']) ||
    typeof value['reachesSuperuser'] !== 'boolean' || !isSome(value['ofTheSession'], isText)
  ) {
    return false;
  }
  const lines = value['lines'] as { before: number | null; length: number; by: EntityRef; role: EntityRef; superuser: boolean | null }[];
  const subject: EntityRef = { source: asked.source, type: 'pg.role', nativeId: asked.subject.nativeId };
  const reaches = lines.some((l) => l.superuser === true);
  return (
    isChained(lines, value['maxLength']) && lines.every((l) => sameRef(l.by, l.before === null ? subject : lines[l.before].role)) &&
    value['reachesSuperuser'] === reaches && !(reaches && value['complete'] === true) && !(value['superuser'] === true && lines.length > 0)
  );
}
