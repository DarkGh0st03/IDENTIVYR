/* Every binding of a cluster (FR-094): ClusterRoleBindings, and approved bindings that are not there. */
import { TestBed } from '@angular/core/testing';
import * as CLUSTER from '../../testing/governance-cluster-documents';
import { FINDING_DOCUMENT, violations } from '../../testing/contract-schema';
import { detail, latest, listing, text } from '../../testing/governance-pages';
import * as LAB from '../../testing/governance-lab-documents';
import { all, q, rows } from '../../testing/page-harness';
import { ApprovedBindingMissing, BindingDivergence, FindingDocument } from './governance.models';
import { bindingName, changeText, declaredText, reasonMeaning } from './governance-text';

const vary = (document: FindingDocument, change: (d: FindingDocument) => void) => {
  const d = structuredClone(document);
  change(d);
  return d;
};
const flat = (el: Element | null) => (el?.textContent ?? '').replace(/\s+/g, ' ').trim();

describe('A binding of the whole cluster', () => {
  it('has no slash before its name, in the list and in the finding, and keeps the one of a namespace', async () => {
    const { el } = await listing(CLUSTER.CLUSTER_OPEN);
    expect(all(el, '[data-testid="binding-name"]').map(flat)).toEqual(['system:extra', 'never-there', 'a/rb', 'ops']);
    TestBed.resetTestingModule();
    const page = (await detail(CLUSTER.CLUSTER_NOT_APPROVED)).el;
    expect(text(page, 'binding-name')).toBe('system:extra');
    expect(text(page, 'observed')).toBe(
      'ObservedBindingsystem:extraUIDcrb-xRoleClusterRole cluster-adminSubjectsServiceAccount a/sa');
    expect(text(page, 'approved')).toContain('no approval names this binding');
  });

  it('is set against its approval like any other, and says that it holds in the whole cluster', async () => {
    const { el } = await detail(CLUSTER.CLUSTER_ROLE_DIFFERS);
    expect(flat(el.querySelector('h2'))).toBe('G03: Role binding that is not as approved');
    expect(text(el, 'statement')).toBe('The binding of the whole cluster differs from its approval: it grants another role');
    expect(text(el, 'observed')).toContain('ClusterRole view');
    expect(text(el, 'approved')).toContain('ClusterRole cluster-admin');
  });

  it('may still exist when it is no longer read', async () => {
    const { el } = await detail(CLUSTER.CLUSTER_ABSENT);
    expect(text(el, 'state')).toContain('it may still exist');
    expect(text(el, 'state')).not.toContain('approved');
  });
});

describe('An approved binding that is not there', () => {
  it('shows what was approved, and that nothing was observed', async () => {
    const { el } = await detail(CLUSTER.CLUSTER_MISSING);
    expect(text(el, 'statement')).toBe('An approved binding was not found: a complete reading does not have it');
    expect(text(el, 'finding')).toContain('Objecta/rbk8s / governance.approved-role-bindinga/rb (an approval in the declarations, not an observed object)');
    expect(text(el, 'approved')).toBe('ApprovedBindinga/rb k8s.role-bindingRoleRole viewSubjectsServiceAccount a/sa');
    expect(text(el, 'observed')).toBe(
      'Observed Nothing: the reading below is complete and does not have this binding. The observation below is the last one that had it.');
    expect(q(el, 'absence-not-shown')).toBeNull();
    expect(text(el, 'evidence')).toContain('last-seen');
  });

  it('does not say that it was ever there without an observation of it', async () => {
    const { el } = await detail(CLUSTER.CLUSTER_NEVER_SEEN);
    expect(text(el, 'observed')).toBe(
      'Observed Nothing: the reading below is complete and does not have this binding. No earlier observation of it is reported: it may never have been there.');
    expect(text(el, 'approved')).toContain('Bindingnever-there k8s.cluster-role-binding');
    expect(q(el, 'no-evidence')).not.toBeNull();
  });

  it('says so when no subject was approved', async () => {
    const d = vary(CLUSTER.CLUSTER_MISSING, (c) => ((c.finding.shown.detail as ApprovedBindingMissing).approved.subjects = []));
    expect(text((await detail(d)).el, 'approved')).toContain('SubjectsNone');
  });

  it.each<[string, (d: FindingDocument) => void]>([
    ['no reading', (d) => (d.finding.shown.coverage = [])],
    ['a reading that never was', (d) => (d.finding.shown.coverage[0].runId = null)],
    ['a reading that cannot show an absence', (d) => d.finding.shown.coverage[0].blocking.push({ code: 'coverage-partial', detail: '' })],
    ['a reading with a reservation', (d) => d.finding.shown.coverage[0].qualifying.push({ code: 'coverage-not-fresh', detail: '' })],
  ])('is not taken as missing with %s', async (_, change) => {
    const { el } = await detail(vary(CLUSTER.CLUSTER_MISSING, change));
    expect(text(el, 'absence-not-shown')).toContain('Do not take the binding as missing');
    expect(text(el, 'observed')).not.toContain('is complete');
  });

  it('stays open while another binding has its name, and says where to look', async () => {
    const { el } = await detail(CLUSTER.CLUSTER_JUDGED_AS_OBSERVED);
    expect(text(el, 'state')).toContain('Open. Could not be verified again: still open');
    expect(text(el, 'latest')).toContain('A binding with this name is there, and it is not as approved. That binding has a finding of its own.');
  });

  it('stays open after a partial reading, which shows no absence', async () => {
    const { el } = await detail(CLUSTER.CLUSTER_MISSING_NOT_VERIFIABLE);
    expect(text(el, 'latest')).toContain('the reading does not establish that it is absent');
    expect(text(el, 'shown')).toContain('What was wrong when it was last seen');
  });

  it.each([
    ['partial', 'This part of the source was read only in part.'],
    ['failed', 'This part of the source could not be read.'],
    ['failed-run', 'The last discovery of this source failed, so it says nothing.'],
    ['unsupported', 'The connector does not read this part of the source.'],
    ['never-attempted', 'No discovery ever tried to read this part of the source.'],
    ['complete-not-eligible', 'The reading completed, but it cannot establish that something is absent.'],
  ])('explains why the reading shows no absence: %s', (result, words) => {
    expect(reasonMeaning(`coverage-${result}`)).toBe(words);
  });

  it('explains a name that was not observed', async () => {
    const d = vary(CLUSTER.CLUSTER_MISSING_NOT_VERIFIABLE, (c) => (c.finding.latest!.reasons = [{ code: 'binding-name-not-observed', detail: '' }]));
    expect(text((await detail(d)).el, 'latest')).toContain('The name of a binding in the same place was not observed: it could be this one.');
  });

  it('is closed as no longer approved when its approval was withdrawn, everywhere, and not as out of the perimeter', async () => {
    const words = 'No longer approved, so no longer expected';
    const { el } = await detail(CLUSTER.CLUSTER_WITHDRAWN);
    expect(text(el, 'state')).toBe(`Closed. ${words}.`);
    expect(text(el, 'latest')).toContain(`: ${words}. Its approval is no longer in the declarations, so it is no longer expected. Nothing was read to say this.`);
    expect(flat(all(el, '[data-testid="history"] > li')[0])).toContain(words);
    expect(el.textContent).not.toContain('perimeter');
    TestBed.resetTestingModule();
    const list = rows((await listing(CLUSTER.CLUSTER_CLOSED, '/findings?state=closed')).el, 'findings').map(flat);
    expect(list.filter((r) => r.includes(words))).toHaveLength(2);
    expect(list.find((r) => r.includes('crb-2'))).toContain('it may still exist');
  });

  it('is closed as compliant when it is there again', async () => {
    expect(text((await detail(CLUSTER.CLUSTER_CAME_BACK)).el, 'state')).toBe('Closed. Observed as compliant.');
  });

  it('has a text of its own only for its own kind and change', () => {
    const missing = { rule: 'G03', object: { source: 'k', type: 'governance.approved-role-binding', nativeId: 'a/b' } };
    expect(changeText(missing, 'CLOSED_COMPLIANT')).toBe('Observed as compliant');
    expect(changeText({ rule: 'G03', object: { source: 'k', type: 'k8s.cluster-role-binding', nativeId: 'u' } }, 'CLOSED_ABSENT')).toContain('may still exist');
    expect(bindingName(null, 'x')).toBe('x');
    expect(bindingName('\u202Ea', 'x\u202E')).toBe('‹U+202E›a/x‹U+202E›');
    expect(declaredText('constructor')).toBeNull();
  });

  it('is not an observed object in the evaluation either, and the page says what the counts hold', async () => {
    const el = await latest(CLUSTER.CLUSTER_LATEST);
    const objects = rows(el, 'not-evaluable').map((r) => flat(r.children[1]));
    expect(objects.filter((o) => o.includes('governance.approved-'))).toHaveLength(3);
    objects.forEach((o) => expect(o.includes('not an observed object')).toBe(o.includes('governance.approved-')));
    expect(el.textContent!.replace(/\s+/g, ' ')).toContain('G03 counts an approval too, beside the binding it approves.');
  });
});

describe('The contract of these answers', () => {
  it.each<[string, FindingDocument, (d: FindingDocument) => void]>([
    ['a cluster binding with a namespace', CLUSTER.CLUSTER_NOT_APPROVED, (d) => ((d.finding.shown.detail as BindingDivergence).observed.namespace = 'a')],
    ['a binding without one', LAB.LAB_BINDING_NEW, (d) => ((d.finding.shown.detail as BindingDivergence).observed.namespace = '')],
    ['a missing binding of another type', CLUSTER.CLUSTER_MISSING, (d) => ((d.finding.shown.detail as ApprovedBindingMissing).expected.type = 'k8s.cluster-role-binding')],
    ['another problem', CLUSTER.CLUSTER_MISSING, (d) => ((d.finding.shown.detail as ApprovedBindingMissing).problem = 'NOT_APPROVED')],
    ['no approval', CLUSTER.CLUSTER_MISSING, (d) => delete (d.finding.shown.detail as Partial<ApprovedBindingMissing>).approved],
  ])('refuses %s', (_, document, change) => {
    expect(violations(document, FINDING_DOCUMENT)).toEqual([]);
    expect(violations(vary(document, change), FINDING_DOCUMENT)).toHaveLength(1);
  });
});
