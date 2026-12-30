import { EntityRef } from './access.models';
import { codeMeaning, visible } from './access-text';
import { reachMeaning } from './reach-text';

/** What the codes mean in a list about a role, a principal of a directory or a chain. Some mean another thing in the answer to one request. */
const LIST_TEXT: Readonly<Record<string, string>> = {
  'boundary-not-observed': 'The part that you asked about was not observed. Its name may be wrong, or it may not be read.',
  'chain-max-length': 'The core follows a chain up to this number of steps. Whoever is reached with the last one was not examined, so there can be more.',
  'object-not-observed': 'A grant names an object that was not observed.',
  'only-configured-databases-and-schemas': 'Only the databases and schemas that the source is configured to read were looked at. The role may have privileges in others.',
  'only-configured-subtrees':
    'Only the parts of the directory that the source is configured to read were looked at. A group outside them can have any member, so a list of groups is never complete. This is not a failure of the reading.',
  'server-version-not-determined': 'The version of the server could not be told from what was observed, and what a role has depends on it.',
  'step-not-decided': 'Of some steps it is not known whether they can be taken. They are listed below, and nobody was looked for beyond them.',
  'subject-is-a-superuser': 'The role is a superuser already.',
  'subject-opens-a-session': 'Somebody opens a session as the role that was asked about.',
  'role-changes-its-memberships': 'The role grants itself the membership. That is a change on the server, and it stays.',
  'superuser-reached': 'A superuser is reached, and nobody was looked for beyond it: it can act as every role. This is not a failure of the reading.',
  'work-limit-reached': 'The work of one question is bounded, and it ran out before everything was examined.',
};

export function listMeaning(code: string): string | null {
  return Object.hasOwn(LIST_TEXT, code) ? LIST_TEXT[code] : code === 'more-reasons' ? codeMeaning(code) : reachMeaning(code);
}

/** What nobody gains by becoming a role that has it. */
const SESSION_TEXT: Readonly<Record<string, string>> = {
  'connect-to-a-database': 'Connecting to a database: the server asks it of the role that opened the session',
  'set-role-of-the-other-role-alone': 'Switching to a role that only the other role may switch to: the server asks it of the role that opened the session',
};

export function sessionText(code: string): string | null {
  return Object.hasOwn(SESSION_TEXT, code) ? SESSION_TEXT[code] : null;
}

const STEP_NAME: Readonly<Record<string, string>> = {
  'create-pod-as': 'run a pod as',
  'impersonate-service-account': 'impersonate',
  'set-role': 'switch with SET ROLE to',
  'admin-self-grant': 'grant itself, as its administrator, the role',
};

/** The step, to be followed by whom it leads to. */
export function stepName(step: string): string | null {
  return Object.hasOwn(STEP_NAME, step) ? STEP_NAME[step] : null;
}

const RULE_TEXT: Readonly<Record<string, string>> = {
  superuser: 'As a superuser',
  'pg-read-all-data': 'By the predefined role pg_read_all_data',
  'pg-write-all-data': 'By the predefined role pg_write_all_data',
  'pg-maintain': 'By the predefined role pg_maintain',
};

export function ruleText(rule: string): string {
  return Object.hasOwn(RULE_TEXT, rule) ? RULE_TEXT[rule] : `By the rule ${visible(rule)}, which this console does not know`;
}

const BY_TEXT: Readonly<Record<string, string>> = {
  granted: 'granted to a role',
  'granted-to-public': 'granted to everybody (PUBLIC)',
  'owner-has-the-default-privileges': 'the owner has it, because the privileges of the object were never changed',
  'public-has-the-default-privileges': 'everybody (PUBLIC) has it, because the privileges of the object were never changed',
};

export function byText(by: string): string {
  return Object.hasOwn(BY_TEXT, by) ? BY_TEXT[by] : `${visible(by)}, which this console does not know`;
}

const TYPE_TEXT: Readonly<Record<string, string>> = { 'pg.database': 'databases', 'pg.schema': 'schemas', 'pg.relation': 'tables, views and sequences' };

export function typeText(type: string): string {
  return Object.hasOwn(TYPE_TEXT, type) ? TYPE_TEXT[type] : visible(type);
}

/** `system:serviceaccount:<namespace>:<name>` */
export function accountName(namespace: string, name: string): string {
  return `system:serviceaccount:${namespace}:${name}`;
}

/** Of a list that holds references of one source: what tells them apart. */
export const idOf = (ref: EntityRef) => visible(ref.nativeId);

/** 1, 2 and 4 */
export function numbers(values: readonly number[]): string {
  return values.length < 2 ? values.join('') : `${values.slice(0, -1).join(', ')} and ${values[values.length - 1]}`;
}
