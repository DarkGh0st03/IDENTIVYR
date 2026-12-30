import { RulePart } from './access.models';
import { codeMeaning, visible } from './access-text';

/** What the codes mean in an answer about what an account reaches. Some mean another thing in the answer to one request. */
const REACH_TEXT: Readonly<Record<string, string>> = {
  'another-namespace': 'A binding in a namespace gives that namespace only, and no other.',
  'collection-request-has-no-name': 'The server gets no name with a request for a whole collection, so a rule for names does not cover it.',
  'name-not-known-when-authorized': 'The server may not know the name when it decides, and the rule is for names only.',
  'not-a-request': 'There is no such request, so there is nothing to give.',
  'not-a-standard-http-method': 'This is not a standard HTTP method: no usual client sends it.',
  'only-configured-namespaces': 'Only the namespaces that the source is configured to read were looked at. The account may have bindings in others.',
  'request-name-not-given': 'The rule is for certain names only, and the core cannot tell whether a request carries one of them.',
  'resource-of-the-whole-cluster':
    'This is about those of the resources that belong to the whole cluster: a binding in a namespace does not give them.',
  'resource-scope-not-observed': 'It holds only if the resource is in a namespace, and nobody observed whether it is.',
  'role-not-found': 'A binding names a role that was not found. It may not exist, or may have been created between two readings and give something.',
  'rule-names-nothing': 'The rule names no resource and no URL.',
  'url-through-a-role-binding': 'A binding in a namespace gives no URL.',
  'work-limit-reached': 'The work of one question is bounded, and it ran out before every binding was examined.',
};

export function reachMeaning(code: string): string | null {
  return Object.hasOwn(REACH_TEXT, code) ? REACH_TEXT[code] : codeMeaning(code);
}

const NO_PART = 'There is no shortened list, because a part of it would look like all of it.';
const TOO_LONG = `${NO_PART} If you asked about every namespace, ask within one. If that is too much as well, ask whether the account has one access.`;
const TOO_LONG_FOR_A_ROLE = `The role has more than one answer may hold. ${NO_PART} Ask within one database or one schema. If that is too much as well, ask whether the role has one privilege.`;
const TOO_LONG_FOR_A_PRINCIPAL = `It is in more groups than one answer may hold. ${NO_PART} Ask whether it is in one group.`;
const TOO_MANY_CREDENTIALS = `The sources hold more than one list may have. ${NO_PART} Choose one source.`;
/** By code, and for a list whose words differ by domain too: by domain and code. */
const ADVICE: Readonly<Record<string, string>> = {
  'reach-max-lines': `The account has more rules than one answer may hold. ${TOO_LONG}`,
  'reach-max-values': `The rules of the account name more verbs, resources and names than one answer may hold. ${TOO_LONG}`,
  'postgresql-privileges reach-max-lines': TOO_LONG_FOR_A_ROLE,
  'postgresql-privileges reach-max-values': TOO_LONG_FOR_A_ROLE,
  'active-directory-membership reach-max-lines': TOO_LONG_FOR_A_PRINCIPAL,
  'active-directory-membership reach-max-values': TOO_LONG_FOR_A_PRINCIPAL,
  'too-many-items-use-source-to-narrow': TOO_MANY_CREDENTIALS,
  'too-many-rows-use-source-to-narrow': TOO_MANY_CREDENTIALS,
  'steps-max-lines': `It could become more identities than one answer may hold. ${NO_PART} This question has no narrower form. Ask whether it may take one step: the permission to run a pod or to impersonate, or SET on one role.`,
};

/** What to do about a refusal, where the core's words are not enough. */
export function refusalAdvice(code: string | undefined, domain?: string): string | null {
  const key = [`${domain} ${code}`, `${code}`].find((k) => Object.hasOwn(ADVICE, k));
  return key === undefined ? null : ADVICE[key];
}

export const groupText = (group: string) => (group === '' ? 'Core group (the empty name)' : visible(group));
export const nameText = (name: string) => (name === '' ? 'The empty name (a request sent without a name)' : visible(name));
/** A resource never stands without its group: the same name can be in several. */
export const resourceText = (r: RulePart['resources'][number]) => `${visible(r.resource)} (${r.apiGroup === '' ? 'core group' : `API group ${visible(r.apiGroup)}`})`;
export const placeText = (namespace: string | null) => (namespace === null ? 'In the whole cluster' : `In namespace ${visible(namespace)}`);
