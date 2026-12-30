import { codeMeaning, visible } from '../access/access-text';
import { CORRELATED_TYPES } from './graph-view';
import { Applicability, CorrelationOutcome } from '../identity/identity.models';
import { APPLICABILITY_TEXT, codeText } from '../identity/view-model';
import { Direction, Group } from './graph.models';

/** What the objects of the four connectors are called: in the list, and in one short word in the drawing. */
const KIND_TEXT: Readonly<Record<string, readonly [string, string]>> = {
  'ad.user': ['AD user account', 'user'],
  'ad.computer': ['AD computer account', 'computer'],
  'ad.group': ['AD group', 'group'],
  'ad.contact': ['AD contact', 'contact'],
  'ad.foreign-security-principal': ['AD principal of another domain', 'foreign'],
  'ad.organizational-unit': ['AD organizational unit', 'AD unit'],
  'hr.employee': ['HR record', 'HR record'],
  'hr.org-unit': ['HR organizational unit', 'HR unit'],
  'k8s.namespace': ['Kubernetes namespace', 'namespace'],
  'k8s.service-account': ['Kubernetes service account', 'service acc.'],
  'k8s.role': ['Kubernetes Role', 'Role'],
  'k8s.cluster-role': ['Kubernetes ClusterRole', 'ClusterRole'],
  'k8s.role-binding': ['Kubernetes RoleBinding', 'RoleBinding'],
  'k8s.cluster-role-binding': ['Kubernetes ClusterRoleBinding', 'CR binding'],
  'k8s.policy-rule': ['Rule of a Kubernetes role', 'rule'],
  'k8s.binding-subject': ['Subject as a Kubernetes binding names it', 'subject'],
  'pg.role': ['PostgreSQL role', 'role'],
  'pg.membership': ['PostgreSQL role membership', 'membership'],
  'pg.database': ['PostgreSQL database', 'database'],
  'pg.schema': ['PostgreSQL schema', 'schema'],
  'pg.relation': ['PostgreSQL table, view or other relation', 'table'],
  'pg.default-acl': ['PostgreSQL default privileges', 'defaults'],
  'pg.policy': ['PostgreSQL row policy', 'policy'],
  'pg.acl-entry': ['PostgreSQL privilege entry', 'privilege'],
};

const known = <T>(table: Readonly<Record<string, T>>, key: string): T | null => (Object.hasOwn(table, key) ? table[key] : null);

export const kindText = (type: string): string => known(KIND_TEXT, type)?.[0] ?? visible(type);
/** A type that the console does not know is told as such in the drawing: its name could be longer than its place. */
export const kindWord = (type: string): string => known(KIND_TEXT, type)?.[1] ?? 'other type';

/** What the neighbours are to the object, when it is the `from` and when it is the `to`. */
const RELATION_TEXT: Readonly<Record<string, readonly [string, string]>> = {
  'ad.member-of': ['Groups it is a direct member of', 'Direct members'],
  'ad.primary-group': ['Its primary group', 'Accounts that have it as their primary group'],
  'hr.member-of': ['Its organizational unit', 'Records in this unit'],
  'hr.reports-to': ['Reports to', 'Records that report to it'],
  'hr.part-of': ['The unit it is part of', 'Units that are part of it'],
  'hr.headed-by': ['Headed by', 'Units it heads'],
  'k8s.in-namespace': ['Its namespace', 'Objects in this namespace'],
  'k8s.has-rule': ['Its rules', 'Roles with this rule'],
  'k8s.has-subject': ['Subjects it names', 'Bindings that name it'],
  'k8s.binds-role': ['The role it binds', 'Bindings of this role'],
  'k8s.subject-service-account': ['The service account that it means', 'Subjects of bindings that mean it'],
  'pg.granted-role': ['The role that is granted', 'Memberships in this role'],
  'pg.member': ['The member', 'Memberships that it has'],
  'pg.granted-by': ['Granted by', 'Memberships that it granted'],
  'pg.owned-by': ['Its owner', 'What it owns'],
  'pg.acl-on': ['What the privilege is on', 'Privilege entries on it'],
  'pg.acl-grantee': ['Who has the privilege', 'Privilege entries for it'],
  'pg.acl-grantor': ['Who granted the privilege', 'Privilege entries that it granted'],
  'pg.default-for-role': ['For what this role creates', 'Default privileges for what it creates'],
  'pg.policy-on': ['The table of the policy', 'Row policies on it'],
  'pg.policy-role': ['Roles the policy is for', 'Row policies for it'],
};

const UNKNOWN_GROUP: Readonly<Record<Direction, string>> = { out: 'Relations from it', in: 'Relations to it' };

export function groupText({ direction, relationshipType }: Group): string {
  const text = known(RELATION_TEXT, relationshipType);
  return text === null ? `${UNKNOWN_GROUP[direction]}: ${visible(relationshipType)}` : text[direction === 'out' ? 0 : 1];
}

export const KNOWN_TYPES = { kinds: Object.keys(KIND_TEXT), relations: Object.keys(RELATION_TEXT) };

export const certaintyText = (value: Applicability): string => APPLICABILITY_TEXT[value];

/** One or two words, for the drawing. Nothing where the evidence is the latest and whole. */
export const CERTAINTY_WORD: Readonly<Record<Applicability, string | null>> = {
  CONTEMPORARY: null,
  UNCERTAIN: 'uncertain',
  UNKNOWN: 'unknown now',
  NOT_OBSERVED_IN_COMPLETE_RUN: 'not seen now',
  HISTORICAL_ONLY: 'historical',
};

export const OUTCOME_WORD: Readonly<Record<CorrelationOutcome, string>> = {
  CONFIRMED: 'derived',
  CANDIDATE: 'candidate',
  AMBIGUOUS: 'ambiguous',
  UNRESOLVED: 'unresolved',
  UNSUPPORTED: 'unsupported',
  NOT_APPLICABLE: 'not applicable',
};

const REASON_TEXT: Readonly<Record<string, string>> = {
  'source-not-configured': 'The source is no longer configured.',
  'object-never-observed': 'Relations name this object, and it was never observed itself.',
  'object-not-contemporary': 'What is known of the object itself is not the latest, or not certain.',
  'no-relationship-type-configured': 'The source is configured without any type of relation.',
  'insufficient-consistency': 'It joins two readings, or was not read at one moment, so what it does not show may exist.',
  'incremental-run': 'The latest reading looked only for what had changed.',
  'incomplete-run': 'The latest discovery did not get to its end.',
  'entry-not-complete': 'This part of the source was not read whole.',
};

/** The meaning of a reason, with its code: the code is what the guides and the source page use. */
export function reasonText(code: string): string {
  const meaning = known(REASON_TEXT, code) ?? codeMeaning(code);
  return meaning === null ? visible(codeText(code)) : `${meaning} (${visible(codeText(code))})`;
}

export const hasPrincipalPage = (type: string): boolean => CORRELATED_TYPES.has(type);
