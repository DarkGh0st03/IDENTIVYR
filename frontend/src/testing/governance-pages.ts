/* Opens a page of findings with one answer of the core, through the real router, interceptor and HTTP testing backend. */
import { HttpTestingController } from '@angular/common/http/testing';
import { FINDINGS_URL, LATEST_EVALUATION_URL } from '../app/governance/governance-api';
import { FindingDocument, FindingPage } from '../app/governance/governance.models';
import { ATTEMPTS_URL } from '../app/governance/history-api';
import { open, q, settle } from './page-harness';

export const text = (el: HTMLElement, id: string) => (q(el, id)?.textContent ?? '').replace(/\s+/g, ' ').trim();
export const click = (el: HTMLElement, id: string) => (q(el, id) as HTMLButtonElement).click();

export async function listing(document: FindingPage, url = '/findings') {
  const p = await open(url);
  const request = p.http.expectOne((r) => r.url === FINDINGS_URL);
  request.flush(document);
  return { ...p, request: request.request, el: await settle(p.harness) };
}

export async function detail(document: FindingDocument) {
  const p = await open(`/findings/detail?id=${document.finding.id}`);
  p.http.expectOne(`${FINDINGS_URL}/${encodeURIComponent(document.finding.id)}`).flush(document);
  return { ...p, el: await settle(p.harness) };
}

/** The page of the latest evaluation also asks how the latest attempt ended: evaluation-history.spec.ts tests that part. */
export async function latest(document: unknown) {
  const p = await open('/findings/evaluation');
  flushAttempt(p.http);
  p.http.expectOne(LATEST_EVALUATION_URL).flush(document as object);
  return settle(p.harness);
}

export const flushAttempt = (http: HttpTestingController) => http.expectOne((r) => r.url === ATTEMPTS_URL).flush({ attempts: [], next: null });
