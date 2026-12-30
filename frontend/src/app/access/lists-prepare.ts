import { EntityRef } from './access.models';
import { DIRECTORY_DOMAIN } from './directory-question';
import { KUBERNETES_DOMAIN } from './kubernetes-question';
import { AccountStep, AccountSubject, DirectorySubject, RoleLine, RoleStep, RoleSubject } from './lists.models';
import { POSTGRESQL_DOMAIN } from './postgresql-question';
import { KubernetesPermissionQuestion } from './reach-permissions';

/** The forward question about one privilege of one role on one object. */
export interface PrivilegeQuestion {
  source: string;
  role: string;
  privilege: string;
  type: string;
  object: string;
}

/** The forward question about one principal in one group. */
export interface GroupQuestion {
  source: string;
  type: string;
  account: string;
  group: string;
}

/** A question about an identity as a whole: what it reaches, or whom it could become. */
export interface IdentityQuestion {
  domain: string;
  source: string;
  subject: AccountSubject | RoleSubject | DirectorySubject;
}

/** A question for a form of the page. It is prepared from what an answer or a page holds, and nothing is sent. */
export type Prepared =
  | { ask: 'permission'; question: KubernetesPermissionQuestion }
  | { ask: 'privilege'; question: PrivilegeQuestion }
  | { ask: 'group'; question: GroupQuestion }
  | { ask: 'reach' | 'steps'; question: IdentityQuestion };

/** What a PostgreSQL server does not let anybody be a member of, and the core refuses to be asked about: pg_database_owner. */
const DATABASE_OWNER = '6171';

/** The question about a privilege of a line. A column is a type of its own there, and the identifier holds the partition, except for a database. */
export function privilegeQuestion(source: string, role: string, line: RoleLine, privilege: string): PrivilegeQuestion {
  const { type, nativeId } = line.object;
  const object = type === 'pg.database' ? nativeId : `${line.partition}/${nativeId}`;
  return line.column === null ? { source, role, privilege, type, object } : { source, role, privilege, type: 'pg.column', object: `${object}/${line.column}` };
}

/** Whether the role that makes the statement may switch to the other. null: the core takes no such question. */
export function roleStepQuestion(line: RoleStep): PrivilegeQuestion | null {
  return line.role.nativeId === DATABASE_OWNER
    ? null
    : { source: line.by.source, role: line.by.nativeId, privilege: 'SET', type: 'pg.role', object: line.role.nativeId };
}

/** The permission that the step of an account rests on. */
export function accountStepQuestion(source: string, line: AccountStep): KubernetesPermissionQuestion | null {
  const about = { apiGroup: '', subresource: null, namespace: line.namespace, url: null };
  return line.step === 'create-pod-as'
    ? { source, user: line.by, permission: { ...about, verb: 'create', resource: 'pods', name: null } }
    : line.step === 'impersonate-service-account'
      ? { source, user: line.by, permission: { ...about, verb: 'impersonate', resource: 'serviceaccounts', name: line.account } }
      : null;
}

const DIRECTORY_TYPES = ['ad.user', 'ad.computer', 'ad.group'];

/** What can be asked about a principal of the inventory. null: nothing, because the question needs what its reference does not hold. */
export function identityQuestion(ref: EntityRef): IdentityQuestion | null {
  const { source, type, nativeId } = ref;
  return type === 'pg.role'
    ? { domain: POSTGRESQL_DOMAIN, source, subject: { kind: 'role', nativeId } }
    : DIRECTORY_TYPES.includes(type)
      ? { domain: DIRECTORY_DOMAIN, source, subject: { kind: 'account', type, nativeId } }
      : null;
}

/** The same for an account that a binding names. The inventory knows an account by its UID, and the question wants its namespace and name. */
export function accountQuestion(source: string, name: string): IdentityQuestion {
  return { domain: KUBERNETES_DOMAIN, source, subject: { kind: 'user', name } };
}
