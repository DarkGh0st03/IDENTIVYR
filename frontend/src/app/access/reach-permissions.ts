import { ReachLine, RulePart } from './access.models';

/** One request that a rule names exactly. */
export interface KubernetesPermission {
  verb: string;
  apiGroup: string | null;
  resource: string | null;
  subresource: string | null;
  namespace: string | null;
  name: string | null;
  url: string | null;
}

/** The forward question about one permission of an account. */
export interface KubernetesPermissionQuestion {
  source: string;
  user: string;
  permission: KubernetesPermission;
}

const MOST = 20;

/** Why a line gives no precise question. */
export const NOT_PRECISE = {
  wildcard: 'the rule has a *, so it names no exact request',
  groups: 'the rule does not name one single API group, and which resource is in which group is not in the answer',
  names: 'the rule is for more than one name, or for the empty one',
  place: 'the rule holds in the whole cluster, and the question can need a namespace or an object that the rule does not name',
  parts: 'everything the rule names is in a part that it does not give here, or that nobody can tell',
  many: `the rule names more than ${MOST} permissions`,
} as const;

export type Permissions = { ask: KubernetesPermission[]; left: number } | { why: string };

const hasWildcard = (values: readonly string[]) => values.some((v) => v.includes('*'));
/** Whether a written value could cover this one. A * is taken to cover everything: too few questions are offered rather than a wrong one. */
const covers = (written: string, value: string) => written === value || written.includes('*');
const aboutVerb = (part: RulePart, verb: string) => part.verbs.some((v) => covers(v, verb));
/** A part that names neither a resource nor a URL is about all of them. */
const aboutAll = (part: RulePart) => part.resources.length === 0 && part.urls.length === 0;

/**
 * The permissions of a rule that can be asked about one by one, as they are written: nothing is chosen in place of a `*`, and
 * what the answer keeps out of the rule, or leaves open, is not offered. `left` counts the pairs that are not offered.
 */
export function permissions(line: ReachLine): Permissions {
  if ([line.verbs, line.apiGroups, line.resources, line.names, line.urls].some(hasWildcard)) {
    return { why: NOT_PRECISE.wildcard };
  }
  const parts = [...line.notGranted, ...line.undecided];
  const verbs = [...new Set(line.verbs)];
  const ofUrls = [...new Set(line.urls)].flatMap((url) =>
    verbs.map((verb) => ({
      offered: !parts.some((p) => aboutVerb(p, verb) && (aboutAll(p) || p.urls.some((u) => covers(u, url)))),
      permission: { verb, apiGroup: null, resource: null, subresource: null, namespace: null, name: null, url },
    })),
  );
  const groups = [...new Set(line.apiGroups)];
  const names = [...new Set(line.names)];
  const resources = [...new Set(line.resources)];
  if (resources.length > 0) {
    if (groups.length !== 1) {
      return { why: NOT_PRECISE.groups };
    }
    if (names.length > 1 || names[0] === '') {
      return { why: NOT_PRECISE.names };
    }
  }
  let elsewhere = false;
  const ofResources = resources.flatMap((written) =>
    verbs.map((verb) => {
      // Without a namespace the core answers list and watch for every resource, and other verbs for those of the whole cluster only.
      const placed = line.namespace !== null || (['list', 'watch'].includes(verb) && names.length === 0);
      elsewhere ||= !placed;
      const [resource, ...sub] = written.split('/');
      // Through a binding in a namespace, the only namespace it gives is that one, which is asked for by its name.
      const itself = line.namespace !== null && groups[0] === '' && resource === 'namespaces' ? line.namespace : null;
      return {
        offered:
          placed &&
          !parts.some((p) => aboutVerb(p, verb) && (aboutAll(p) || p.resources.some((r) => covers(r.apiGroup, groups[0]) && covers(r.resource, written)))),
        permission: {
          verb, apiGroup: groups[0], resource, subresource: sub.length > 0 ? sub.join('/') : null, namespace: line.namespace, name: names[0] ?? itself, url: null,
        },
      };
    }),
  );
  const all = [...ofResources, ...ofUrls];
  const ask = all.filter((p) => p.offered).map((p) => p.permission);
  if (ask.length === 0) {
    return { why: elsewhere ? NOT_PRECISE.place : NOT_PRECISE.parts };
  }
  return ask.length > MOST ? { why: NOT_PRECISE.many } : { ask, left: all.length - ask.length };
}
